package main

// BuildKit attestations (docker buildx build --sbom=true --provenance=true).
//
// BuildKit stores the SBOM (SPDX) and the SLSA provenance of each platform in
// an attestation manifest inside the image index (platform unknown/unknown,
// annotation vnd.docker.reference.type=attestation-manifest, pointing at the
// platform with vnd.docker.reference.digest). OpenArtifact reads neither:
// it only indexes cosign tags and OCI referrers. So the image shows no SBOM,
// no provenance and answers 422 no_sbom to a scan.
//
// oa-scanner re-publishes these statements as OCI referrers
// (OA_SBOM_BUILDKIT=true, the default):
//   - an SBOM statement as an SBOM referrer of the platform (the bare
//     SPDX/CycloneDX document), which OpenArtifact ingests as the platform's
//     SBOM report and scans;
//   - every statement (SBOM, provenance) as a DSSE-envelope referrer of the
//     platform and of the index, which OpenArtifact lists as attestations.
//     Its image page shows the attachments of the tag's manifest (the index),
//     and only envelope referrers are listed there, not bare SBOM referrers.
//     BuildKit does not sign, so they are listed as not verified.
//
// Nothing is tagged and the image itself is not changed.

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// buildKitStatement is one in-toto statement of a BuildKit attestation manifest.
type buildKitStatement struct {
	platformDigest string
	predicateType  string
	raw            []byte // the statement
	predicate      []byte
}

// importBuildKit publishes the BuildKit attestations of the index job.ArtifactID
// for the platforms in subs as referrers. It returns the platform digests
// that got an SBOM from it.
func (w *ScannerWorker) importBuildKit(ctx context.Context, job ScanJob, subs []ScanJob) map[string]bool {
	if !w.cfg.BuildKitAttestations || w.cfg.Registry == "" {
		return nil
	}
	if t, err := w.repositoryType(ctx, job.Repo); err != nil || t != "hosted" {
		return nil // proxies are read-only; OpenArtifact indexes hosted repositories only
	}
	wanted := map[string]string{}
	for _, s := range subs {
		wanted[s.ArtifactID] = s.Platform
	}

	stmts, err := w.buildKitStatements(ctx, job)
	if err != nil {
		w.debugf("buildkit: cannot read attestations of %s: %v", job, err)
		return nil
	}
	if len(stmts) == 0 {
		w.debugf("buildkit: %s has no BuildKit attestations", job)
		return nil
	}

	repo, err := w.parseRepo(w.imageRepo(job))
	if err != nil {
		return nil
	}
	opts := w.remoteOpts(ctx)
	withSBOM := map[string]bool{}
	for _, st := range stmts {
		platform, ok := wanted[st.platformDigest]
		if !ok {
			continue // platform not selected by OA_PLATFORMS
		}
		what := predicateLabel(st.predicateType)

		// Where the statement goes. OpenArtifact ingests an SBOM only from a
		// bare SBOM referrer, and lists attachments only from envelope
		// referrers; its image page shows the attachments of the tag's
		// manifest, the index.
		type target struct {
			subject, as string
			push        func() (string, bool, error)
		}
		envelope := func(subject string) func() (string, bool, error) {
			return func() (string, bool, error) {
				return pushAttestationReferrer(repo, subject, st.predicateType, st.raw, "buildkit", opts)
			}
		}
		var targets []target
		if isSBOMPredicate(st.predicateType) {
			targets = append(targets, target{st.platformDigest, "SBOM", func() (string, bool, error) {
				return pushSBOMReferrer(repo, st.platformDigest, st.predicate, "buildkit", opts)
			}})
		}
		targets = append(targets, target{st.platformDigest, "attestation", envelope(st.platformDigest)})
		if job.ArtifactID != st.platformDigest {
			targets = append(targets, target{job.ArtifactID, "attestation", envelope(job.ArtifactID)})
		}

		var published []string
		failed := false
		for _, t := range targets {
			digest, created, err := t.push()
			if err != nil {
				logError("Publishing the BuildKit %s of %s [%s] as %s of %s failed: %v", what, job, platform, t.as, t.subject, err)
				failed = true
				continue
			}
			if t.as == "SBOM" {
				withSBOM[st.platformDigest] = true
			}
			if created {
				published = append(published, fmt.Sprintf("%s of %s (%s)", t.as, shortDigest(t.subject), shortDigest(digest)))
			} else {
				w.debugf("buildkit: %s of %s [%s] already published as %s of %s (%s)", what, job, platform, t.as, t.subject, digest)
			}
		}
		if len(published) > 0 {
			logInfo("Published the BuildKit %s of %s [%s] as OCI referrers: %s", what, job, platform, strings.Join(published, ", "))
		} else if !failed {
			w.debugf("buildkit: %s of %s [%s] was already published", what, job, platform)
		}
	}
	return withSBOM
}

// buildKitStatements reads the in-toto statements of the attestation
// manifests in the index job.ArtifactID.
func (w *ScannerWorker) buildKitStatements(ctx context.Context, job ScanJob) ([]buildKitStatement, error) {
	repo, err := w.parseRepo(w.imageRepo(job))
	if err != nil {
		return nil, err
	}
	idx, err := remote.Index(repo.Digest(job.ArtifactID), w.remoteOpts(ctx)...)
	if err != nil {
		return nil, err
	}
	m, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	var out []buildKitStatement
	for _, d := range m.Manifests {
		if d.Annotations["vnd.docker.reference.type"] != "attestation-manifest" {
			continue
		}
		platformDigest := d.Annotations["vnd.docker.reference.digest"]
		if !strings.HasPrefix(platformDigest, "sha256:") {
			continue
		}
		img, err := idx.Image(d.Digest)
		if err != nil {
			w.debugf("buildkit: attestation manifest %s: %v", d.Digest, err)
			continue
		}
		for _, l := range readLayers(img) {
			st, ok := decodeStatement(l.data)
			if !ok {
				continue
			}
			out = append(out, buildKitStatement{
				platformDigest: platformDigest,
				predicateType:  st.PredicateType,
				raw:            l.data,
				predicate:      st.Predicate,
			})
		}
	}
	return out, nil
}

// shortDigest abbreviates sha256:<hex> for log lines.
func shortDigest(d string) string {
	if h, ok := strings.CutPrefix(d, "sha256:"); ok && len(h) > 12 {
		return "sha256:" + h[:12]
	}
	return d
}
