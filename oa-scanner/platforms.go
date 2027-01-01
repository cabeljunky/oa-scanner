package main

// Multi-platform images.
//
// A docker tag often points to an image index (manifest list) with one image
// manifest per platform (linux/amd64, linux/arm64, ...). OpenArtifact scans an
// image from the SBOM attached to the digest it is asked about, and SBOMs and
// attestations are usually per platform. So a job whose digest is an index is
// expanded into one job per platform manifest: each platform gets its own
// origin sync, SBOM (attached to the platform digest) and scan.
//
// OA_PLATFORMS selects the platforms: "all" (default) or a list such as
// "linux/amd64,linux/arm64". BuildKit attestation manifests (platform
// unknown/unknown) are never scanned as platforms.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// parsePlatforms parses OA_PLATFORMS. nil means all platforms.
func parsePlatforms(raw string) ([]v1.Platform, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "all") {
		return nil, nil
	}
	var out []v1.Platform
	for _, item := range parseCSVList(raw) {
		p, err := v1.ParsePlatform(item)
		if err != nil {
			return nil, fmt.Errorf("invalid platform %q: %w", item, err)
		}
		if p.OS == "" || p.Architecture == "" {
			return nil, fmt.Errorf("invalid platform %q (want os/arch[/variant])", item)
		}
		out = append(out, *p)
	}
	return out, nil
}

func platformsString(ps []v1.Platform) string {
	if len(ps) == 0 {
		return "all"
	}
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ",")
}

// wantPlatform reports whether p is selected by OA_PLATFORMS.
func (w *ScannerWorker) wantPlatform(p v1.Platform) bool {
	if len(w.cfg.Platforms) == 0 {
		return true
	}
	for _, want := range w.cfg.Platforms {
		if p.Satisfies(want) {
			return true
		}
	}
	return false
}

// expandPlatforms returns one job per selected platform when job's digest is
// a multi-platform index in the OpenArtifact registry, nil when it is a
// single-platform image. skipped lists platforms left out by OA_PLATFORMS.
func (w *ScannerWorker) expandPlatforms(ctx context.Context, job ScanJob) (jobs []ScanJob, skipped []string, err error) {
	repo, err := w.parseRepo(w.imageRepo(job))
	if err != nil {
		return nil, nil, err
	}
	desc, err := remote.Get(repo.Digest(job.ArtifactID), w.remoteOpts(ctx)...)
	if err != nil {
		return nil, nil, err
	}
	if !desc.MediaType.IsIndex() {
		if why := notAnImage(desc); why != "" {
			return nil, nil, fmt.Errorf("%w: %s", errNotImage, why)
		}
		return nil, nil, nil
	}
	idx, err := desc.ImageIndex()
	if err != nil {
		return nil, nil, err
	}
	m, err := idx.IndexManifest()
	if err != nil {
		return nil, nil, err
	}
	for _, d := range m.Manifests {
		if d.Platform == nil || d.Platform.OS == "unknown" || d.Annotations["vnd.docker.reference.type"] != "" {
			continue // attestation manifests, not a runnable platform
		}
		if d.MediaType.IsIndex() {
			continue // nested index: rare, not expanded further
		}
		if !w.wantPlatform(*d.Platform) {
			skipped = append(skipped, d.Platform.String())
			continue
		}
		sub := job
		sub.ArtifactID = d.Digest.String()
		sub.Platform = d.Platform.String()
		sub.Index = job.ArtifactID
		jobs = append(jobs, sub)
	}
	if len(jobs) == 0 {
		return nil, skipped, errNoPlatforms
	}
	return jobs, skipped, nil
}

// imageRepo is the registry repository of job's image.
func (w *ScannerWorker) imageRepo(job ScanJob) string {
	return fmt.Sprintf("%s/%s/%s", w.cfg.Registry, job.Repo, job.imagePath())
}

// locateImage finds job's image in the OpenArtifact registry.
//
// The package listing does not say exactly how an image is addressed in the
// registry: its name may or may not start with the repository name, and its
// sha256 may not be the manifest digest. Candidates are tried in order:
//
//  1. <repo>/<name>@<digest> and <repo>/<name without "<repo>/">@<digest>
//  2. the same paths by tag (the listing version), whose manifest digest
//     then replaces the listing digest.
//
// When nothing matches, the job is marked ImageMissing.
func (w *ScannerWorker) locateImage(ctx context.Context, job ScanJob) ScanJob {
	paths := []string{job.Name}
	if trimmed, ok := strings.CutPrefix(job.Name, job.Repo+"/"); ok && trimmed != "" {
		paths = append(paths, trimmed)
	}
	opts := w.remoteOpts(ctx)
	var tried []string
	unreachable := false

	for _, p := range paths {
		repo, err := w.parseRepo(fmt.Sprintf("%s/%s/%s", w.cfg.Registry, job.Repo, p))
		if err != nil {
			continue
		}
		ref := repo.Digest(job.ArtifactID)
		tried = append(tried, ref.String())
		if _, err := remote.Head(ref, opts...); err == nil {
			if p != job.Name {
				w.debugf("image: %s is stored as %s", job, ref)
				job.Name = p // the listing name repeated the repository
			}
			job.ImagePath = p
			return job
		} else if !isNotFound(err) {
			unreachable = true
			w.debugf("image: HEAD %s: %v", ref, err)
		}
	}

	if tag := job.Version; tag != "" && !strings.HasPrefix(tag, "sha256:") {
		for _, p := range paths {
			repo, err := w.parseRepo(fmt.Sprintf("%s/%s/%s", w.cfg.Registry, job.Repo, p))
			if err != nil {
				continue
			}
			ref := repo.Tag(tag)
			tried = append(tried, ref.String())
			desc, err := remote.Head(ref, opts...)
			if err != nil {
				if !isNotFound(err) {
					unreachable = true
					w.debugf("image: HEAD %s: %v", ref, err)
				}
				continue
			}
			logInfo("Image %s resolved by tag: %s -> %s (the package listing digest %s is not a manifest in the registry)", job, ref, desc.Digest, job.ArtifactID)
			job.Name = p
			job.ImagePath = p
			job.ArtifactID = desc.Digest.String()
			return job
		}
	}

	if unreachable {
		// Not a definite "not found": keep the job as it is.
		w.debugf("image: could not locate %s in the registry (errors above); continuing with the listing values", job)
		return job
	}
	logWarn("Image %s not found in the OpenArtifact registry (tried %s); SBOM generation and platform detection are skipped", job, strings.Join(tried, ", "))
	job.ImageMissing = true
	return job
}

var errNoPlatforms = fmt.Errorf("no platform of the index matches OA_PLATFORMS")

var errNotImage = errors.New("not a container image")

// notAnImage returns why the manifest in desc is not a container image (an
// SBOM, signature or other OCI artifact), or "" when it is one.
func notAnImage(desc *remote.Descriptor) string {
	var m v1.Manifest
	if err := json.Unmarshal(desc.Manifest, &m); err != nil {
		return "" // unknown: let OpenArtifact decide
	}
	if m.ArtifactType != "" {
		return "OCI artifact of type " + m.ArtifactType
	}
	switch m.Config.MediaType {
	case types.DockerConfigJSON, types.OCIConfigJSON, "":
	default:
		return "config media type " + string(m.Config.MediaType)
	}
	for _, l := range m.Layers {
		if !l.MediaType.IsLayer() {
			return "layer media type " + string(l.MediaType)
		}
	}
	return ""
}

// scanImage handles a docker job: expands a multi-platform index into its
// platforms and scans each of them.
func (w *ScannerWorker) scanImage(ctx context.Context, job ScanJob) {
	// Inspecting an image in a proxy repository makes the proxy fetch manifests
	// from its upstream. Without a place for its SBOM that is only worth it
	// when origin sync uses the result.
	if job.Platform == "" && !w.cfg.OriginSync && !job.proxySBOM() {
		if info, err := w.repositoryInfo(ctx, job.Repo); err == nil && strings.EqualFold(info.RepoType, "proxy") {
			w.debugf("platforms: %s is in proxy repository %q; scanned as one image without registry lookups", job, job.Repo)
			w.scanOne(ctx, job)
			return
		}
	}
	if job.Platform == "" && w.cfg.Registry != "" {
		job = w.locateImage(ctx, job)
	}
	if job.Platform == "" && w.cfg.Registry != "" && !job.ImageMissing {
		subs, skipped, err := w.expandPlatforms(ctx, job)
		switch {
		case errors.Is(err, errNotImage):
			w.debugf("scan: skipped %s: %v (attachments are handled with their image)", job, err)
			return
		case err == errNoPlatforms:
			logWarn("Scan skipped for %s: none of its platforms (%s) is selected by OA_PLATFORMS=%s", job, strings.Join(skipped, ", "), platformsString(w.cfg.Platforms))
			return
		case err != nil:
			// Without registry access the image is scanned as one artifact.
			w.debugf("platforms: cannot inspect %s (%v); scanning it as a single image", job, err)
		case len(subs) > 0:
			if job.proxySBOM() {
				cached, err := w.cachedPlatforms(ctx, job, subs)
				if err != nil {
					logWarn("Scan skipped for %s: cannot tell which of its platforms were pulled through the proxy: %v", job, err)
					return
				}
				if n := len(subs) - len(cached); n > 0 {
					w.debugf("platforms: %d platforms of %s were not pulled through the proxy and are not scanned", n, job)
				}
				subs = cached
			}
			names := make([]string, len(subs))
			for i, s := range subs {
				names[i] = s.Platform
			}
			msg := fmt.Sprintf("%s is a multi-platform image: scanning %d platforms (%s)", job, len(subs), strings.Join(names, ", "))
			if len(skipped) > 0 {
				msg += fmt.Sprintf(", skipping %s (OA_PLATFORMS=%s)", strings.Join(skipped, ", "), platformsString(w.cfg.Platforms))
			}
			logInfo("%s", msg)
			// Publishers often attest the index itself (signatures, VEX).
			if w.cfg.OriginSync {
				w.syncOrigin(ctx, job)
			}
			// docker buildx --sbom/--provenance: OpenArtifact does not read the
			// attestations BuildKit stores in the index; publish them as referrers.
			fromBuildKit := w.importBuildKit(ctx, job, subs)
			for i := range subs {
				subs[i].SBOMAttached = fromBuildKit[subs[i].ArtifactID]
			}
			for _, sub := range subs {
				if ctx.Err() != nil {
					return
				}
				w.scanOne(ctx, sub)
			}
			// OpenArtifact shows the tag with the index digest: give the index
			// an SBOM and a scan of its own, or the tag shows neither.
			w.scanIndex(ctx, job, subs)
			return
		}
	}
	w.scanOne(ctx, job)
}

// scanIndex scans the index of a multi-platform image. OpenArtifact keys SBOMs
// and scans by manifest digest and shows a tag with its index digest, so
// without this the SBOMs and results of the platforms never show on the tag.
// An index without an SBOM gets one made from its platforms' SBOMs: the
// document itself for a single platform, otherwise the union of their
// components as CycloneDX.
func (w *ScannerWorker) scanIndex(ctx context.Context, job ScanJob, subs []ScanJob) {
	if ctx.Err() != nil || !w.scanned.claim(job.Repo+"|"+job.ArtifactID) {
		return
	}
	status, body, scanners, err := w.requestScan(ctx, job)
	if err != nil {
		logError("Scan trigger failed for %s: %v", job, err)
		return
	}
	if status == http.StatusUnprocessableEntity && isNoSBOM(body) && (w.cfg.GenerateSBOM || w.cfg.BuildKitAttestations) && w.sbomPossible(ctx, job) {
		if w.attachIndexSBOM(ctx, job, subs) {
			if status, body, scanners, err = w.rescanAfterSBOM(ctx, job); err != nil {
				return
			}
		}
	}
	w.reportScan(job, status, body, scanners)
}

// attachIndexSBOM attaches an SBOM built from the platforms' SBOMs to the
// index. It returns true when one was attached.
func (w *ScannerWorker) attachIndexSBOM(ctx context.Context, job ScanJob, subs []ScanJob) bool {
	var docs [][]byte
	for _, sub := range subs {
		if doc := w.imageSBOM(ctx, sub); doc != nil {
			docs = append(docs, doc)
		} else {
			w.debugf("sbom: %s has no SBOM in the registry; left out of the index SBOM", sub)
		}
	}
	if len(docs) == 0 {
		w.debugf("sbom: no platform of %s has an SBOM; the index gets none", job)
		return false
	}
	doc := mergeSBOMs(docs)
	source := fmt.Sprintf("the SBOMs of %d platforms", len(docs))

	if job.proxySBOM() {
		where, err := w.storeProxySBOM(ctx, job, doc, "oa-scanner")
		if err != nil {
			logError("Storing the SBOM of the index of %s failed: %v", job, err)
			return false
		}
		logInfo("Stored the SBOM of %s (index %s, from %s), %s", job, job.ArtifactID, source, where)
		return true
	}

	ok, reason := w.openArtifactSBOMFrom(ctx, job, componentsFromSBOM(doc), source)
	if ok {
		return true
	}
	if !w.cfg.SBOMPush {
		logWarn("SBOM for %s not attached: OpenArtifact's SBOM function can't be used (%s) and pushing SBOMs is disabled (OA_SBOM_PUSH=false)", job, reason)
		return false
	}
	repo, err := w.parseRepo(w.imageRepo(job))
	if err != nil {
		return false
	}
	ref, _, err := pushSBOMReferrer(repo, job.ArtifactID, doc, "oa-scanner", w.remoteOpts(ctx))
	if err != nil {
		logError("Attaching the SBOM to the index of %s failed: %v", job, err)
		return false
	}
	logInfo("Attached SBOM to %s (index %s, from %s) as OCI referrer %s", job, job.ArtifactID, source, ref)
	return true
}

// imageSBOM returns the SBOM document attached to job's digest in the
// OpenArtifact registry (referrer or cosign tag), or nil.
func (w *ScannerWorker) imageSBOM(ctx context.Context, job ScanJob) []byte {
	if job.proxySBOM() {
		return w.storedSBOM(ctx, job)
	}
	atts, err := w.discoverAttachments(ctx, w.imageRepo(job), job.ArtifactID, "")
	if err != nil {
		w.debugf("sbom: cannot list attachments of %s: %v", job, err)
		return nil
	}
	for _, a := range atts {
		if a.Source == "buildkit" {
			continue // describes the platforms, read through their referrers
		}
		if doc := sbomDocument(a); doc != nil {
			return doc
		}
	}
	return nil
}
