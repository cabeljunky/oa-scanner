package main

// SBOM generation for docker images that were pushed without one.
//
// OpenArtifact scans a container image from the SBOM stored with it and answers
// 422 no_sbom when there is none. With OA_GENERATE_SBOM=true, oa-scanner then:
//
//  1. pulls the image from the OpenArtifact registry by digest,
//  2. catalogs its contents with syft into a CycloneDX JSON SBOM,
//  3. pushes the SBOM as an OCI referrer of the image digest (no tag), which
//     OpenArtifact ingests on push, and
//  4. requests the vulnerability scan again.
//
// OpenArtifact only ingests SBOMs pushed to hosted docker repositories. Where
// those of images in proxy repositories go is decided in proxyimage.go.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/format"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	// Pure-Go SQLite driver (no CGO): syft needs it to read the RPM database
	// of newer RHEL/Fedora/Amazon Linux images. The syft CLI imports it the same way.
	_ "modernc.org/sqlite"
)

// cycloneDXMediaType is the layer media type OpenArtifact (and cosign) use for
// a CycloneDX JSON SBOM.
const cycloneDXMediaType = "application/vnd.cyclonedx+json"

// SBOMGenerator creates and attaches SBOMs. The interface keeps the scan flow
// testable without pulling real images.
type SBOMGenerator interface {
	// Generate returns a CycloneDX JSON SBOM of the image ref
	// (registry/repo/image@sha256:...) and the number of packages found.
	Generate(ctx context.Context, ref string) (sbom []byte, packages int, err error)
	// Attach pushes sbom as an OCI referrer of the image repository/image with
	// the given manifest digest and returns the referrer's digest.
	Attach(ctx context.Context, imageRepo, digest string, sbom []byte) (referrer string, err error)
}

// sbomState tracks generation per manifest digest so an image is processed
// once per process run, even when several tags point to it.
type sbomState struct {
	mu   sync.Mutex
	done map[string]bool
}

// sbomFallbackPlatform is the platform cataloged when an index could not be
// expanded: the first one selected in OA_PLATFORMS, else linux/amd64.
func sbomFallbackPlatform(ps []v1.Platform) v1.Platform {
	if len(ps) > 0 {
		return ps[0]
	}
	return v1.Platform{OS: "linux", Architecture: "amd64"}
}

func (s *sbomState) reset() {
	s.mu.Lock()
	s.done = nil
	s.mu.Unlock()
}

func (s *sbomState) release(key string) {
	s.mu.Lock()
	delete(s.done, key)
	s.mu.Unlock()
}

func (s *sbomState) claim(digest string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done == nil {
		s.done = map[string]bool{}
	}
	if s.done[digest] {
		return false
	}
	s.done[digest] = true
	return true
}

// isNoSBOM reports whether a 422 body is OpenArtifact's no_sbom error.
func isNoSBOM(body []byte) bool {
	var e struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &e)
	return e.Code == "no_sbom" || strings.Contains(string(body), "no_sbom")
}

// sbomPossible reports whether an SBOM can be attached to job's image:
// hosted repository, or a store for the SBOMs of proxied images, and image
// present in the registry.
func (w *ScannerWorker) sbomPossible(ctx context.Context, job ScanJob) bool {
	repoType, err := w.repositoryType(ctx, job.Repo)
	if err != nil {
		logWarn("SBOM not generated for %s: cannot determine repository type: %v", job, err)
		return false
	}
	if repoType != "hosted" && !job.proxySBOM() {
		w.debugf("sbom: not generated for %s (%s repository); %s", job, repoType, w.whyNoProxySBOM())
		return false
	}
	if job.ImageMissing {
		w.debugf("sbom: not generated for %s: image not found in the OpenArtifact registry", job)
		return false
	}
	return true
}

// syftSBOM generates an SBOM with syft and pushes it next to the image.
// It returns true when an SBOM was attached.
func (w *ScannerWorker) syftSBOM(ctx context.Context, job ScanJob) bool {
	if w.sbomGen == nil {
		return false
	}
	if !w.sbomDone.claim(job.Repo + "|" + job.ArtifactID) {
		w.debugf("sbom: %s already generated for %s in this run; not repeating", job.ArtifactID, job)
		return false
	}

	imageRepo := w.imageRepo(job)
	ref := imageRepo + "@" + job.ArtifactID

	logInfo("Generating SBOM with syft for %s (%s)", job, ref)
	started := time.Now()
	sbom, packages, err := w.sbomGen.Generate(ctx, ref)
	if err != nil {
		logError("SBOM generation failed for %s: %v", job, err)
		return false
	}
	w.debugf("sbom: %s cataloged %d packages, %d bytes in %s", job, packages, len(sbom), time.Since(started))

	if job.proxySBOM() {
		where, err := w.storeProxySBOM(ctx, job, sbom, "syft")
		if err != nil {
			logError("Storing the SBOM of %s failed: %v", job, err)
			return false
		}
		logInfo("Stored the SBOM of %s (%d packages), %s, in %s", job, packages, where, time.Since(started).Round(time.Millisecond))
		return true
	}

	// Prefer OpenArtifact's own SBOM function: nothing is pushed.
	ok, reason := w.openArtifactSBOMFrom(ctx, job, componentsFromSBOM(sbom), "syft")
	if ok {
		return true
	}
	if !w.cfg.SBOMPush {
		logWarn("SBOM for %s not attached: OpenArtifact's SBOM function can't be used (%s) and pushing SBOMs is disabled (OA_SBOM_PUSH=false)", job, reason)
		return false
	}
	logInfo("Pushing the syft SBOM of %s as an OCI referrer: OpenArtifact's SBOM function can't be used (%s)", job, reason)

	referrer, err := w.sbomGen.Attach(ctx, imageRepo, job.ArtifactID, sbom)
	if err != nil {
		logError("SBOM attach failed for %s: %v", job, err)
		return false
	}
	logInfo("Attached SBOM to %s as OCI referrer %s of %s@%s (%d packages) in %s", job, referrer, imageRepo, job.ArtifactID, packages, time.Since(started).Round(time.Millisecond))
	return true
}

// warnOnce reports true the first time key is seen in this run.
func (w *ScannerWorker) warnOnce(key string) bool {
	_, seen := w.warned.LoadOrStore(key, true)
	return !seen
}

// repositoryType returns hosted, proxy or group for repo.
func (w *ScannerWorker) repositoryType(ctx context.Context, repo string) (string, error) {
	info, err := w.repositoryInfo(ctx, repo)
	if err != nil {
		return "", err
	}
	return strings.ToLower(info.RepoType), nil
}

// repositoryInfo returns a repository's settings (type, upstream_url) from
// the sweep's repository list or GET /api/v1/repository/{name}.
func (w *ScannerWorker) repositoryInfo(ctx context.Context, repo string) (Repository, error) {
	if v, ok := w.repoInfo.Load(repo); ok {
		return v.(Repository), nil
	}
	reqURL := fmt.Sprintf("%s/api/v1/repository/%s", w.cfg.BaseURL, url.PathEscape(repo))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return Repository{}, err
	}
	if w.cfg.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+w.cfg.APIToken)
	}
	resp, err := w.doWithRetry(ctx, req)
	if err != nil {
		return Repository{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Repository{}, fmt.Errorf("GET /api/v1/repository/%s returned HTTP %d", repo, resp.StatusCode)
	}
	var r Repository
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return Repository{}, fmt.Errorf("decode repository: %w", err)
	}
	w.repoInfo.Store(repo, r)
	return r, nil
}

// ---------------------------------------------------------------------------
// syft + go-containerregistry implementation
// ---------------------------------------------------------------------------

type syftGenerator struct {
	registry string // host[:port]
	insecure bool   // plain HTTP registry
	username string
	token    string
	platform v1.Platform // platform to catalog of a multi-platform image
}

func newSyftGenerator(cfg Config) *syftGenerator {
	return &syftGenerator{
		registry: cfg.Registry,
		insecure: cfg.RegistryInsecure,
		username: "oa-scanner", // OpenArtifact ignores the username; the token is the password
		token:    cfg.APIToken,
		platform: sbomFallbackPlatform(cfg.Platforms),
	}
}

func (g *syftGenerator) remoteOpts(ctx context.Context) []remote.Option {
	return []remote.Option{
		remote.WithContext(ctx),
		remote.WithAuth(&authn.Basic{Username: g.username, Password: g.token}),
		remote.WithTransport(newRealmFixTransport(remote.DefaultTransport, g.registry)),
	}
}

func (g *syftGenerator) Generate(ctx context.Context, ref string) ([]byte, int, error) {
	// Pull with go-containerregistry rather than syft's own registry client:
	// it lets us fix OpenArtifact's relative token realm (see transport.go).
	var nameOpts []name.Option
	if g.insecure {
		nameOpts = append(nameOpts, name.Insecure)
	}
	r, err := name.ParseReference(ref, nameOpts...)
	if err != nil {
		return nil, 0, fmt.Errorf("parse %q: %w", ref, err)
	}
	img, err := pullImage(r, g.platform, g.remoteOpts(ctx))
	if err != nil {
		return nil, 0, fmt.Errorf("pull image: %w", err)
	}

	dir, err := os.MkdirTemp("", "oa-scanner-sbom-*")
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			logWarn("Could not remove the temporary image directory %s: %v", dir, err)
		}
	}()
	lp, err := layout.Write(dir, empty.Index)
	if err != nil {
		return nil, 0, err
	}
	if err := lp.AppendImage(img); err != nil {
		return nil, 0, fmt.Errorf("download image: %w", err)
	}

	src, err := syft.GetSource(ctx, dir, syft.DefaultGetSourceConfig().WithSources("oci-dir"))
	if err != nil {
		return nil, 0, fmt.Errorf("open image: %w", err)
	}
	// Closing the source cleans up the image (image.Image.Cleanup): the layers
	// syft unpacked into its temporary directory.
	defer func() {
		if err := src.Close(); err != nil {
			logWarn("Could not remove the unpacked layers of %s: %v", ref, err)
		}
	}()

	s, err := syft.CreateSBOM(ctx, src, syft.DefaultCreateSBOMConfig())
	if err != nil {
		return nil, 0, fmt.Errorf("catalog image: %w", err)
	}

	enc, err := cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.DefaultEncoderConfig())
	if err != nil {
		return nil, 0, err
	}
	data, err := format.Encode(*s, enc)
	if err != nil {
		return nil, 0, fmt.Errorf("encode CycloneDX: %w", err)
	}
	return data, s.Artifacts.Packages.PackageCount(), nil
}

// pullImage resolves ref to one image. For a multi-platform index it takes
// the configured platform, else the first real (non-attestation) platform.
func pullImage(ref name.Reference, platform v1.Platform, opts []remote.Option) (v1.Image, error) {
	desc, err := remote.Get(ref, opts...)
	if err != nil {
		return nil, err
	}
	if !desc.MediaType.IsIndex() {
		return desc.Image()
	}
	idx, err := desc.ImageIndex()
	if err != nil {
		return nil, err
	}
	m, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	var first *v1.Descriptor
	for i := range m.Manifests {
		d := m.Manifests[i]
		if d.Platform == nil || d.Platform.OS == "unknown" || d.Annotations["vnd.docker.reference.type"] != "" {
			continue
		}
		if first == nil {
			first = &m.Manifests[i]
		}
		if d.Platform.Satisfies(platform) {
			return idx.Image(d.Digest)
		}
	}
	if first == nil {
		return nil, fmt.Errorf("index %s has no image manifests", ref)
	}
	return idx.Image(first.Digest)
}

// Attach pushes sbom as an OCI referrer of the image digest in imageRepo
// (no tag) and returns the referrer's digest. OpenArtifact ingests it as the
// SBOM of that digest.
func (g *syftGenerator) Attach(ctx context.Context, imageRepo, digest string, sbom []byte) (string, error) {
	var nameOpts []name.Option
	if g.insecure {
		nameOpts = append(nameOpts, name.Insecure)
	}
	repo, err := name.NewRepository(imageRepo, nameOpts...)
	if err != nil {
		return "", fmt.Errorf("parse image repository %q: %w", imageRepo, err)
	}
	ref, _, err := pushSBOMReferrer(repo, digest, sbom, "syft", g.remoteOpts(ctx))
	if err != nil {
		return "", fmt.Errorf("push SBOM referrer of %s@%s: %w", imageRepo, digest, err)
	}
	return ref, nil
}
