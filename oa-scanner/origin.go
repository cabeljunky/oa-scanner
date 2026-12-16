package main

// Origin sync: bring the supply-chain metadata an image's origin publishes
// (SBOM, cosign signatures, attestations such as SLSA provenance and OpenVEX)
// into OpenArtifact when it is missing there.
//
//   - Proxy repositories: the origin is the repository's upstream_url. Proxies
//     are read-only in OpenArtifact and attachments are only indexed in hosted
//     repositories, so oa-scanner reports what the origin has and imports its
//     OpenVEX as VEX statements for the image digest.
//   - Hosted repositories mapped in OA_ORIGINS: missing attachments (cosign
//     .sig/.att/.sbom tags, OCI referrers) are copied next to the image, where
//     OpenArtifact indexes them, and OpenVEX is imported as VEX statements.
//
// Attachments are discovered in three places at the origin:
//   - cosign tags sha256-<hex>.sig / .att / .sbom
//   - OCI referrers of the digest (Referrers API or its tag fallback)
//   - BuildKit attestation manifests inside an image index (docker buildx)

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

// maxAttachmentLayer bounds how much of one attachment layer is read.
const maxAttachmentLayer = 32 << 20

var errNotAtOrigin = errors.New("digest not found at origin")

// attachment is one SBOM, signature or attestation found for an image digest.
type attachment struct {
	Kind          string // sbom, signature, attestation
	PredicateType string // in-toto predicate type or SBOM media type
	Source        string // cosign-tag, referrer, buildkit
	Tag           string // cosign tag name (cosign-tag)
	Digest        string // manifest digest of the attachment (referrer)
	statements    []inTotoStatement
	layers        []attLayer // raw layers, for signature verification
	rawSBOM       []byte     // buildkit SBOM predicate, to re-publish as a .sbom tag
	rawSBOMType   string

	Verified   bool   // signature checked (or verification disabled / unsigned allowed)
	VerifyNote string // why it is (not) verified
}

// attLayer is one layer of an attachment manifest.
type attLayer struct {
	data        []byte
	mediaType   string
	annotations map[string]string
}

func (a attachment) label() string {
	switch {
	case a.Kind == "attestation" && a.PredicateType != "":
		return predicateLabel(a.PredicateType)
	case a.Kind == "sbom":
		return "sbom"
	default:
		return a.Kind
	}
}

type inTotoStatement struct {
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

// predicateLabel turns an in-toto predicate type into a short name.
func predicateLabel(pt string) string {
	switch {
	case isVEXPredicate(pt):
		return "vex"
	case isSBOMPredicate(pt):
		return "sbom"
	case strings.Contains(pt, "slsa.dev/provenance"):
		return "provenance"
	case strings.Contains(pt, "cosign.sigstore.dev/attestation/vuln"):
		return "vuln-scan"
	default:
		return "attestation"
	}
}

func isVEXPredicate(pt string) bool {
	return strings.Contains(pt, "openvex.dev")
}

func isSBOMPredicate(pt string) bool {
	return strings.HasPrefix(pt, "https://spdx.dev/Document") || strings.HasPrefix(pt, "https://cyclonedx.org/bom")
}

// ---------------------------------------------------------------------------
// Origin resolution
// ---------------------------------------------------------------------------

// parseOrigins parses OA_ORIGINS: "repo=registry/prefix,repo2=registry2".
func parseOrigins(raw string) (map[string]string, error) {
	out := map[string]string{}
	for _, item := range parseCSVList(raw) {
		repo, prefix, ok := strings.Cut(item, "=")
		repo, prefix = strings.TrimSpace(repo), strings.Trim(strings.TrimSpace(prefix), "/")
		if !ok || repo == "" || prefix == "" {
			return nil, fmt.Errorf("invalid entry %q (want repo=registry/prefix)", item)
		}
		prefix = strings.TrimPrefix(strings.TrimPrefix(prefix, "https://"), "http://")
		out[repo] = prefix
	}
	return out, nil
}

// upstreamImageRepo maps a proxy's upstream_url and an image name to the
// origin repository, e.g. https://dhi.io + nginx -> dhi.io/nginx.
func upstreamImageRepo(upstreamURL, image string) (string, error) {
	u, err := url.Parse(upstreamURL)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid upstream_url %q", upstreamURL)
	}
	host := u.Host
	switch host {
	case "registry-1.docker.io", "docker.io", "registry.hub.docker.com":
		host = "index.docker.io" // go-containerregistry adds library/ for official images
	}
	path := strings.Trim(u.Path, "/")
	path = strings.TrimSuffix(strings.TrimPrefix(path, "v2"), "/")
	path = strings.Trim(path, "/")
	if path != "" {
		return host + "/" + path + "/" + image, nil
	}
	return host + "/" + image, nil
}

// originFor returns the origin image repository for job and whether
// attachments may be copied into OpenArtifact (hosted repositories only).
func (w *ScannerWorker) originFor(ctx context.Context, job ScanJob) (string, bool, error) {
	info, err := w.repositoryInfo(ctx, job.Repo)
	if err != nil {
		return "", false, err
	}
	switch strings.ToLower(info.RepoType) {
	case "proxy":
		if info.UpstreamURL == "" {
			return "", false, nil
		}
		origin, err := upstreamImageRepo(info.UpstreamURL, job.imagePath())
		return origin, false, err
	case "hosted":
		prefix, ok := w.cfg.Origins[job.Repo]
		if !ok {
			return "", false, nil
		}
		return prefix + "/" + job.imagePath(), true, nil
	default:
		return "", false, nil
	}
}

// ---------------------------------------------------------------------------
// Registry access
// ---------------------------------------------------------------------------

// oaKeychain authenticates to the OpenArtifact registry with OA_TOKEN and
// leaves every other registry to the next keychain (docker config).
type oaKeychain struct {
	host  string
	token string
}

func (k oaKeychain) Resolve(r authn.Resource) (authn.Authenticator, error) {
	if k.token != "" && r.RegistryStr() == k.host {
		return &authn.Basic{Username: "oa-scanner", Password: k.token}, nil
	}
	return authn.Anonymous, nil
}

func (w *ScannerWorker) remoteOpts(ctx context.Context) []remote.Option {
	kc := authn.NewMultiKeychain(oaKeychain{host: w.cfg.Registry, token: w.cfg.APIToken}, authn.DefaultKeychain)
	return []remote.Option{
		remote.WithContext(ctx),
		remote.WithAuthFromKeychain(kc),
		remote.WithTransport(newRealmFixTransport(remote.DefaultTransport, w.cfg.Registry)),
		// A rate limit is handled by pausing the registry (pauseOrigin), not
		// by go-containerregistry's own retries, which only burn more pulls.
		remote.WithRetryStatusCodes(http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout),
		remote.WithRetryPredicate(retryableRegistryError),
	}
}

func (w *ScannerWorker) parseRepo(repo string) (name.Repository, error) {
	var opts []name.Option
	if w.cfg.RegistryInsecure && strings.HasPrefix(repo, w.cfg.Registry+"/") {
		opts = append(opts, name.Insecure)
	}
	return name.NewRepository(repo, opts...)
}

func isNotFound(err error) bool {
	var te *transport.Error
	return errors.As(err, &te) && (te.StatusCode == http.StatusNotFound)
}

// discoverAttachments lists the attachments of digest in repo.
//
// Registries such as Docker Hub count manifest GETs against a pull rate
// limit but not HEADs, so existence is checked with HEAD and content is only
// fetched when it exists. Digest-addressed content (the image index and its
// BuildKit attestation manifests) is read from mirror, OpenArtifact's own
// copy of the same image, when given.
func (w *ScannerWorker) discoverAttachments(ctx context.Context, repoName, digest, mirror string) ([]attachment, error) {
	repo, err := w.parseRepo(repoName)
	if err != nil {
		return nil, err
	}
	opts := w.remoteOpts(ctx)
	// One puller for all requests of this check: the registry token is
	// fetched once instead of for every request.
	if p, err := remote.NewPuller(opts...); err == nil {
		opts = append(opts, remote.Reuse(p))
	}
	subject := repo.Digest(digest)

	head, err := remote.Head(subject, opts...)
	if err != nil {
		switch {
		case isRateLimited(err):
			return nil, fmt.Errorf("%w: %v", errRateLimited, err)
		case isNotFound(err):
			return nil, errNotAtOrigin
		}
		return nil, fmt.Errorf("head %s: %w", subject, err)
	}

	var atts []attachment

	// 1. cosign tags
	prefix := strings.Replace(digest, ":", "-", 1)
	for _, suffix := range []string{"sig", "att", "sbom"} {
		tag := repo.Tag(prefix + "." + suffix)
		if _, err := remote.Head(tag, opts...); err != nil {
			if isRateLimited(err) {
				return nil, fmt.Errorf("%w: %v", errRateLimited, err)
			}
			if !isNotFound(err) {
				w.debugf("origin: %s: %v", tag, err)
			}
			continue
		}
		img, err := remote.Image(tag, opts...)
		if err != nil {
			if isRateLimited(err) {
				return nil, fmt.Errorf("%w: %v", errRateLimited, err)
			}
			w.debugf("origin: %s: %v", tag, err)
			continue
		}
		layers := readLayers(img)
		a := attachment{Source: "cosign-tag", Tag: tag.TagStr(), layers: layers}
		switch suffix {
		case "sig":
			a.Kind = "signature"
		case "sbom":
			a.Kind = "sbom"
		case "att":
			// one .att tag holds one DSSE envelope per statement (provenance, vex ...)
			added := false
			for _, l := range layers {
				st, ok := decodeStatement(l.data)
				if !ok {
					continue
				}
				atts = append(atts, attachment{
					Kind: "attestation", Source: "cosign-tag", Tag: a.Tag, PredicateType: st.PredicateType,
					statements: []inTotoStatement{st}, layers: []attLayer{l},
				})
				added = true
			}
			if added {
				continue
			}
			a.Kind = "attestation"
		}
		atts = append(atts, a)
	}

	// 2. OCI referrers
	if idx, err := remote.Referrers(subject, opts...); err == nil {
		if m, err := idx.IndexManifest(); err == nil {
			for _, d := range m.Manifests {
				a := attachment{Source: "referrer", Digest: d.Digest.String(), PredicateType: d.ArtifactType}
				if pt := d.Annotations["dev.sigstore.bundle.predicateType"]; pt != "" {
					a.PredicateType = pt
				}
				if img, err := remote.Image(repo.Digest(d.Digest.String()), opts...); err == nil {
					a.layers = readLayers(img)
					a.statements = statementsOf(a.layers)
					if a.PredicateType == "" || strings.Contains(a.PredicateType, "sigstore.bundle") || strings.Contains(a.PredicateType, "in-toto") {
						if len(a.statements) > 0 {
							a.PredicateType = a.statements[0].PredicateType
						}
					}
				}
				a.Kind = classifyReferrer(a.PredicateType, d.ArtifactType)
				atts = append(atts, a)
			}
		}
	} else {
		if isRateLimited(err) {
			return nil, fmt.Errorf("%w: %v", errRateLimited, err)
		}
		w.debugf("origin: referrers of %s: %v", subject, err)
	}

	// 3. BuildKit attestation manifests inside an index
	if head.MediaType.IsIndex() {
		if idx, err := w.readIndex(subject, mirror, digest, opts); err == nil {
			if m, err := idx.IndexManifest(); err == nil {
				for _, d := range m.Manifests {
					if d.Annotations["vnd.docker.reference.type"] != "attestation-manifest" {
						continue
					}
					img, err := idx.Image(d.Digest)
					if err != nil {
						continue
					}
					for _, l := range readLayers(img) {
						st, ok := decodeStatement(l.data)
						if !ok {
							continue
						}
						a := attachment{Kind: "attestation", Source: "buildkit", Digest: d.Digest.String(), PredicateType: st.PredicateType, statements: []inTotoStatement{st}, layers: []attLayer{l}}
						if isSBOMPredicate(st.PredicateType) {
							a.Kind = "sbom"
							a.rawSBOM = st.Predicate
							a.rawSBOMType = "application/spdx+json"
							if strings.Contains(st.PredicateType, "cyclonedx") {
								a.rawSBOMType = cycloneDXMediaType
							}
						}
						atts = append(atts, a)
					}
				}
			}
		}
	}
	return atts, nil
}

// readIndex reads an image index by digest, preferring the mirror (same
// content, no upstream rate limit) and falling back to the origin.
func (w *ScannerWorker) readIndex(subject name.Digest, mirror, digest string, opts []remote.Option) (v1.ImageIndex, error) {
	if mirror != "" {
		if mr, err := w.parseRepo(mirror); err == nil {
			if idx, err := remote.Index(mr.Digest(digest), opts...); err == nil {
				if _, err := idx.IndexManifest(); err == nil {
					return idx, nil
				}
			}
		}
	}
	idx, err := remote.Index(subject, opts...)
	if err != nil {
		if isRateLimited(err) {
			return nil, fmt.Errorf("%w: %v", errRateLimited, err)
		}
		return nil, err
	}
	return idx, nil
}

var errRateLimited = errors.New("registry rate limit reached")

// retryableRegistryError is go-containerregistry's retry rule (temporary and
// connection errors) without rate limits.
func retryableRegistryError(err error) bool {
	if err == nil || isRateLimited(err) {
		return false
	}
	var te *transport.Error
	if errors.As(err, &te) {
		return te.Temporary()
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, net.ErrClosed)
}

// isRateLimited reports whether err is a registry rate-limit answer
// (HTTP 429, Docker Hub TOOMANYREQUESTS).
func isRateLimited(err error) bool {
	var te *transport.Error
	if errors.As(err, &te) && te.StatusCode == http.StatusTooManyRequests {
		return true
	}
	return err != nil && strings.Contains(err.Error(), "TOOMANYREQUESTS")
}

func classifyReferrer(predicateType, artifactType string) string {
	switch {
	case isSBOMPredicate(predicateType),
		strings.Contains(artifactType, "spdx"), strings.Contains(artifactType, "cyclonedx"):
		return "sbom"
	case strings.Contains(artifactType, "signature"), strings.Contains(artifactType, "notary"):
		return "signature"
	default:
		return "attestation"
	}
}

// readLayers reads the layers of an attachment manifest (bounded in size).
func readLayers(img v1.Image) []attLayer {
	m, err := img.Manifest()
	if err != nil {
		return nil
	}
	layers, err := img.Layers()
	if err != nil {
		return nil
	}
	var out []attLayer
	for i, l := range layers {
		if size, err := l.Size(); err != nil || size > maxAttachmentLayer {
			continue
		}
		rc, err := l.Uncompressed()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, maxAttachmentLayer))
		_ = rc.Close()
		if err != nil {
			continue
		}
		al := attLayer{data: data}
		if i < len(m.Layers) {
			al.mediaType = string(m.Layers[i].MediaType)
			al.annotations = m.Layers[i].Annotations
		}
		out = append(out, al)
	}
	return out
}

// statementsOf decodes the in-toto statements held by layers: bare
// statements (BuildKit), DSSE envelopes (cosign .att) and Sigstore bundles.
func statementsOf(layers []attLayer) []inTotoStatement {
	var out []inTotoStatement
	for _, l := range layers {
		if st, ok := decodeStatement(l.data); ok {
			out = append(out, st)
		}
	}
	return out
}

func decodeStatement(data []byte) (inTotoStatement, bool) {
	var probe struct {
		inTotoStatement
		Payload      string `json:"payload"`
		PayloadType  string `json:"payloadType"`
		DSSEEnvelope *struct {
			Payload string `json:"payload"`
		} `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return inTotoStatement{}, false
	}
	payload := probe.Payload
	if probe.DSSEEnvelope != nil {
		payload = probe.DSSEEnvelope.Payload
	}
	if payload != "" {
		raw, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			return inTotoStatement{}, false
		}
		return decodeStatement(raw)
	}
	if probe.PredicateType == "" {
		return inTotoStatement{}, false
	}
	return probe.inTotoStatement, true
}

// ---------------------------------------------------------------------------
// Sync
// ---------------------------------------------------------------------------

// syncOrigin compares the origin's attachments of job's image with
// OpenArtifact and fills the gaps. It returns true when an SBOM was added.
func (w *ScannerWorker) syncOrigin(ctx context.Context, job ScanJob) bool {
	claimKey := job.Repo + "|" + job.ArtifactID
	if !w.originDone.claim(claimKey) {
		return false
	}
	origin, writable, err := w.originFor(ctx, job)
	if err != nil {
		logWarn("Origin check skipped for %s: %v", job, err)
		return false
	}
	if origin == "" {
		w.debugf("origin: no origin known for %s (proxy without upstream_url, or hosted repo not in OA_ORIGINS)", job)
		return false
	}

	host := registryHost(origin)
	if until, paused := w.originPausedUntil(host); paused {
		w.debugf("origin: check of %s skipped: %s is rate limited until %s", job, host, until.Format(time.TimeOnly))
		w.originDone.release(claimKey) // check again in a later sweep
		return false
	}

	originRef := origin + "@" + job.ArtifactID
	mirror := ""
	if w.cfg.Registry != "" {
		mirror = w.imageRepo(job)
	}
	atts, err := w.discoverAttachments(ctx, origin, job.ArtifactID, mirror)
	if errors.Is(err, errRateLimited) {
		w.pauseOrigin(host, err)
		w.originDone.release(claimKey)
		return false
	}
	if errors.Is(err, errNotAtOrigin) {
		logInfo("Origin %s does not have %s; nothing to sync", origin, job.ArtifactID)
		return false
	}
	if err != nil {
		logWarn("Origin check failed for %s at %s: %v", job, origin, err)
		return false
	}
	if len(atts) == 0 {
		w.debugf("origin: %s has no SBOM, signatures or attestations", originRef)
		return false
	}
	w.verifyAttachments(ctx, origin, job.ArtifactID, atts)
	verified := 0
	for _, a := range atts {
		if a.Verified {
			verified++
		}
	}
	logInfo("Origin %s has %s (%d of %d verified)", originRef, summarize(atts), verified, len(atts))
	w.reportUnverified(job, atts)
	if verified == 0 {
		return false
	}

	sbomAdded := false
	if writable {
		sbomAdded = w.copyMissing(ctx, job, origin, atts)
	} else {
		logInfo("Origin attachments of %s are not copied: proxy repository %q is read-only in OpenArtifact", job, job.Repo)
	}
	w.importVEX(ctx, job, originRef, atts)
	return sbomAdded
}

// reportUnverified logs, per reason, the attachments that are not imported.
// Unsigned attachments (BuildKit provenance, plain SBOMs) are normal and
// logged at debug level; failed signatures and wrong subjects are warnings.
func (w *ScannerWorker) reportUnverified(job ScanJob, atts []attachment) {
	byReason := map[string][]attachment{}
	for _, a := range atts {
		if !a.Verified {
			byReason[a.VerifyNote] = append(byReason[a.VerifyNote], a)
		}
	}
	reasons := make([]string, 0, len(byReason))
	for r := range byReason {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	for _, r := range reasons {
		if strings.HasPrefix(r, "not signed") {
			w.debugf("origin: not importing %s for %s: %s (set OA_IMPORT_UNSIGNED=true to import unsigned items)", summarize(byReason[r]), job, r)
			continue
		}
		logWarn("Not importing %s for %s from origin: %s", summarizeLabels(byReason[r]), job, r)
	}
}

// summarizeLabels lists labels, with a count when one occurs more than once:
// "6 provenance, sbom".
func summarizeLabels(atts []attachment) string {
	counts := map[string]int{}
	for _, a := range atts {
		counts[a.label()]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		if counts[k] > 1 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
		} else {
			parts = append(parts, k)
		}
	}
	return strings.Join(parts, ", ")
}

func summarize(atts []attachment) string {
	counts := map[string]int{}
	for _, a := range atts {
		counts[a.label()]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
	}
	return strings.Join(parts, ", ")
}

// copyMissing copies cosign tags and referrers that OpenArtifact lacks, and
// re-publishes a BuildKit SBOM as an OCI referrer when there is no other SBOM.
func (w *ScannerWorker) copyMissing(ctx context.Context, job ScanJob, origin string, atts []attachment) bool {
	target := w.imageRepo(job)
	have, err := w.discoverAttachments(ctx, target, job.ArtifactID, "")
	if err != nil {
		logWarn("Cannot list attachments of %s in OpenArtifact: %v", job, err)
		return false
	}
	present := map[string]bool{}
	hasSBOM := false
	for _, a := range have {
		present[a.Source+"|"+a.Tag+"|"+a.Digest] = true
		if a.Kind == "sbom" && a.Source != "buildkit" {
			hasSBOM = true
		}
	}

	originRepo, err := w.parseRepo(origin)
	if err != nil {
		logWarn("Invalid origin %q: %v", origin, err)
		return false
	}
	targetRepo, err := w.parseRepo(target)
	if err != nil {
		logWarn("Invalid target %q: %v", target, err)
		return false
	}
	opts := w.remoteOpts(ctx)

	// A manifest is copied only when everything it holds is verified (an .att
	// tag holds several attestations).
	manifestOK := map[string]bool{}
	for _, a := range atts {
		key := a.Source + "|" + a.Tag + "|" + a.Digest
		if ok, seen := manifestOK[key]; !seen || ok {
			manifestOK[key] = a.Verified
		}
	}

	copied, skipped, sbomAdded := 0, 0, false

	// An SBOM from the origin goes in through OpenArtifact's own SBOM function
	// when it can (nothing pushed); SBOM tags/referrers are only copied when not.
	sbomViaOA := false
	if !hasSBOM {
		for _, a := range atts {
			doc := sbomDocument(a)
			if doc == nil || !a.Verified {
				continue
			}
			ok, reason := w.openArtifactSBOMFrom(ctx, job, componentsFromSBOM(doc), "the origin "+origin)
			if ok {
				sbomViaOA, sbomAdded = true, true
			} else {
				w.debugf("origin: SBOM of %s not imported through OpenArtifact: %s", job, reason)
			}
			break
		}
	}
	done := map[string]bool{}
	for _, a := range atts {
		key := a.Source + "|" + a.Tag + "|" + a.Digest
		if done[key] || a.Source == "buildkit" || !manifestOK[key] {
			continue
		}
		if a.Kind == "sbom" && (sbomViaOA || !w.cfg.SBOMPush) {
			continue // provided through OpenArtifact, or pushing SBOMs is disabled
		}
		done[key] = true
		if present[key] {
			skipped++
			continue
		}
		var src, dst name.Reference
		if a.Source == "cosign-tag" {
			src, dst = originRepo.Tag(a.Tag), targetRepo.Tag(a.Tag)
		} else {
			src, dst = originRepo.Digest(a.Digest), targetRepo.Digest(a.Digest)
		}
		if err := copyManifest(src, dst, opts); err != nil {
			logError("Copy of %s %s from %s failed: %v", a.label(), src.Identifier(), origin, err)
			continue
		}
		copied++
		if a.Kind == "sbom" || (a.Kind == "attestation" && isSBOMPredicate(a.PredicateType)) {
			sbomAdded = true
		}
		w.debugf("origin: copied %s %s -> %s", a.label(), src, dst)
	}

	// BuildKit keeps its SBOM inside the image index, which OpenArtifact does
	// not read as an SBOM. Publish it as an OCI referrer (no tag) when nothing
	// else provides one.
	if !hasSBOM && !sbomAdded && w.cfg.SBOMPush {
		for _, a := range atts {
			if a.Source != "buildkit" || a.rawSBOM == nil || !a.Verified {
				continue
			}
			ref, _, err := pushSBOMReferrer(targetRepo, job.ArtifactID, a.rawSBOM, "buildkit", opts)
			if err != nil {
				logError("Publishing the origin's BuildKit SBOM for %s failed: %v", job, err)
				break
			}
			copied++
			sbomAdded = true
			w.debugf("origin: published BuildKit SBOM of %s as OCI referrer %s", job, ref)
			break
		}
	}

	switch {
	case copied > 0:
		logInfo("Copied %d attachments from %s to %s (%d already present)", copied, origin, target, skipped)
	case skipped > 0:
		w.debugf("origin: all %d attachments of %s already present in OpenArtifact", skipped, job)
	}
	return sbomAdded
}

// sbomDocument returns the SBOM document an attachment carries, or nil.
func sbomDocument(a attachment) []byte {
	if a.Kind != "sbom" {
		return nil
	}
	if a.rawSBOM != nil {
		return a.rawSBOM
	}
	for _, st := range a.statements {
		if isSBOMPredicate(st.PredicateType) {
			return st.Predicate
		}
	}
	if len(a.layers) > 0 {
		return a.layers[0].data
	}
	return nil
}

// copyManifest copies one image or index manifest (and its blobs).
func copyManifest(src, dst name.Reference, opts []remote.Option) error {
	desc, err := remote.Get(src, opts...)
	if err != nil {
		return err
	}
	if desc.MediaType.IsIndex() {
		idx, err := desc.ImageIndex()
		if err != nil {
			return err
		}
		return remote.WriteIndex(dst, idx, opts...)
	}
	img, err := desc.Image()
	if err != nil {
		return err
	}
	return remote.Write(dst, img, opts...)
}

// ---------------------------------------------------------------------------
// OpenVEX -> OpenArtifact VEX statements
// ---------------------------------------------------------------------------

type openVEXDoc struct {
	Statements []struct {
		Vulnerability   json.RawMessage `json:"vulnerability"`
		Status          string          `json:"status"`
		Justification   string          `json:"justification"`
		ImpactStatement string          `json:"impact_statement"`
		ActionStatement string          `json:"action_statement"`
	} `json:"statements"`
}

type vexStatement struct {
	ArtifactID      string `json:"artifact_id"`
	VulnID          string `json:"vuln_id"`
	Status          string `json:"status"`
	Justification   string `json:"justification,omitempty"`
	ImpactStatement string `json:"impact_statement,omitempty"`
	ActionStatement string `json:"action_statement,omitempty"`
}

var vexStatuses = map[string]bool{"affected": true, "not_affected": true, "fixed": true, "under_investigation": true}

// vulnID reads an OpenVEX vulnerability: a string (v0.0.x) or an object with
// name/@id (v0.2.0).
func vulnID(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct {
		Name string `json:"name"`
		ID   string `json:"@id"`
	}
	if json.Unmarshal(raw, &o) == nil {
		if o.Name != "" {
			return o.Name
		}
		return o.ID
	}
	return ""
}

// vexStatementsFrom converts the OpenVEX attestations in atts.
func vexStatementsFrom(atts []attachment, artifactID, originRef string) []vexStatement {
	byVuln := map[string]vexStatement{}
	for _, a := range atts {
		if !a.Verified {
			continue
		}
		for _, st := range a.statements {
			if !isVEXPredicate(st.PredicateType) {
				continue
			}
			var doc openVEXDoc
			if json.Unmarshal(st.Predicate, &doc) != nil {
				continue
			}
			for _, s := range doc.Statements {
				id := vulnID(s.Vulnerability)
				if id == "" || !vexStatuses[s.Status] {
					continue
				}
				v := vexStatement{ArtifactID: artifactID, VulnID: id, Status: s.Status, ActionStatement: s.ActionStatement}
				if s.Status == "not_affected" {
					if s.Justification == "" {
						continue // OpenArtifact requires a justification for not_affected
					}
					v.Justification = s.Justification
				}
				v.ImpactStatement = strings.TrimSpace(s.ImpactStatement + " (imported by oa-scanner from " + originRef + ")")
				byVuln[id] = v // later statements win, as in OpenVEX
			}
		}
	}
	out := make([]vexStatement, 0, len(byVuln))
	for _, v := range byVuln {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VulnID < out[j].VulnID })
	return out
}

// importVEX records the origin's OpenVEX statements for the image digest,
// skipping decisions OpenArtifact already holds unchanged.
func (w *ScannerWorker) importVEX(ctx context.Context, job ScanJob, originRef string, atts []attachment) {
	stmts := vexStatementsFrom(atts, job.ArtifactID, originRef)
	if len(stmts) == 0 {
		return
	}
	existing, err := w.existingVEX(ctx, job)
	if err != nil {
		logWarn("Cannot read VEX statements of %s: %v", job, err)
		return
	}

	applied, unchanged, failed := 0, 0, 0
	for _, s := range stmts {
		if e, ok := existing[s.VulnID]; ok && e.Status == s.Status && e.Justification == s.Justification {
			unchanged++
			continue
		}
		if err := w.putVEX(ctx, job.Repo, s); err != nil {
			failed++
			w.debugf("vex: %s %s: %v", job, s.VulnID, err)
			continue
		}
		applied++
	}
	if failed > 0 {
		logWarn("VEX import for %s from %s: %d applied, %d unchanged, %d failed (run with -debug for details)", job, originRef, applied, unchanged, failed)
		return
	}
	logInfo("VEX import for %s from %s: %d applied, %d unchanged", job, originRef, applied, unchanged)
}

func (w *ScannerWorker) existingVEX(ctx context.Context, job ScanJob) (map[string]vexStatement, error) {
	reqURL := fmt.Sprintf("%s/api/v1/repositories/%s/vex/statements?artifact_id=%s", w.cfg.BaseURL, url.PathEscape(job.Repo), url.QueryEscape(job.ArtifactID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	if w.cfg.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+w.cfg.APIToken)
	}
	resp, err := w.doWithRetry(ctx, req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var result struct {
		Statements []vexStatement `json:"statements"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}
	out := map[string]vexStatement{}
	for _, s := range result.Statements {
		out[s.VulnID] = s
	}
	return out, nil
}

func (w *ScannerWorker) putVEX(ctx context.Context, repo string, s vexStatement) error {
	body, _ := json.Marshal(s)
	reqURL := fmt.Sprintf("%s/api/v1/repositories/%s/vex/statements", w.cfg.BaseURL, url.PathEscape(repo))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, reqURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if w.cfg.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+w.cfg.APIToken)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.doWithRetry(ctx, req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

// ---------------------------------------------------------------------------
// Rate-limit back-off per origin registry
// ---------------------------------------------------------------------------

func registryHost(repo string) string {
	host, _, _ := strings.Cut(repo, "/")
	return host
}

func (w *ScannerWorker) originPausedUntil(host string) (time.Time, bool) {
	v, ok := w.originPause.Load(host)
	if !ok {
		return time.Time{}, false
	}
	until := v.(time.Time)
	if time.Now().After(until) {
		w.originPause.CompareAndDelete(host, v)
		logInfo("Resuming origin checks at %s after the rate-limit pause", host)
		return time.Time{}, false
	}
	return until, true
}

// pauseOrigin stops origin checks at host for OA_ORIGIN_BACKOFF.
func (w *ScannerWorker) pauseOrigin(host string, cause error) {
	until := time.Now().Add(w.cfg.OriginBackoff)
	if _, loaded := w.originPause.LoadOrStore(host, until); loaded {
		return
	}
	hint := ""
	if auth, err := authn.DefaultKeychain.Resolve(mustRegistry(host)); err == nil && auth == authn.Anonymous {
		hint = fmt.Sprintf(" No credentials are configured for %s: log in (docker login) and mount the config.json via DOCKER_CONFIG for a higher limit.", host)
	}
	logWarn("Rate limit reached at %s; origin checks for this registry are paused until %s (OA_ORIGIN_BACKOFF=%s) and retried in a later sweep.%s Cause: %v",
		host, until.Format(time.TimeOnly), w.cfg.OriginBackoff, hint, cause)
}

func mustRegistry(host string) name.Registry {
	r, err := name.NewRegistry(host)
	if err != nil {
		r, _ = name.NewRegistry("index.docker.io")
	}
	return r
}
