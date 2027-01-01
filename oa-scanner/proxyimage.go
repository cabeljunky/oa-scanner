package main

// Images in proxy repositories.
//
// OpenArtifact scans an image from the SBOM stored for its digest, and reads
// SBOMs only from what is pushed to a hosted repository. Nothing can be pushed
// to a proxy, so the SBOM of a proxied image goes elsewhere:
//
//   - to OpenArtifact's SBOM upload (POST …/sbom/upload) when it has one: the
//     SBOM and the scan are stored with the proxied image itself;
//   - else to OA_PROXY_SBOM_REPO, a hosted docker repository that only holds
//     SBOMs: the scan is stored there, under the digest of the image.
//
// Without either the images of a proxy stay unscanned, which is logged once.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// maxSBOMSize is the largest SBOM OpenArtifact stores.
const maxSBOMSize = 32 << 20

// scanRunLimit is how long OpenArtifact lets a scan run.
const scanRunLimit = 2 * time.Minute

// uploadSupport caches whether OpenArtifact can store an uploaded SBOM.
type uploadSupport struct {
	mu      sync.Mutex
	checked bool
	ok      bool
}

func (u *uploadSupport) reset() {
	u.mu.Lock()
	u.checked = false
	u.mu.Unlock()
}

// scanRepo is the repository job's SBOM and scan are stored in.
func (j ScanJob) scanRepo() string {
	if j.StoreRepo != "" {
		return j.StoreRepo
	}
	return j.Repo
}

// proxySBOM reports whether the image is in a proxy repository and there is a
// place to store its SBOM (withSBOMStore).
func (j ScanJob) proxySBOM() bool { return j.UploadSBOM || j.StoreRepo != "" }

// isProxy reports whether repo is known to be a proxy repository.
func (w *ScannerWorker) isProxy(ctx context.Context, repo string) bool {
	t, err := w.repositoryType(ctx, repo)
	return err == nil && t == "proxy"
}

// withSBOMStore sets where the SBOM of an image in a proxy repository is
// stored. Other jobs, and images that can't get one, are returned as they are.
func (w *ScannerWorker) withSBOMStore(ctx context.Context, job ScanJob) ScanJob {
	if !w.cfg.GenerateSBOM || w.cfg.Registry == "" || !slices.Contains(w.cfg.SBOMGenerators, "syft") || !w.isProxy(ctx, job.Repo) {
		return job
	}
	if w.canUploadSBOM(ctx, job.Repo) {
		job.UploadSBOM = true
	} else {
		job.StoreRepo = w.proxySBOMRepo(ctx)
	}
	return job
}

// canUploadSBOM asks OpenArtifact, once per sweep, whether it has the SBOM
// upload. A request without a digest stores nothing: a version that has the
// upload refuses it with 400, an older one doesn't know the route.
func (w *ScannerWorker) canUploadSBOM(ctx context.Context, repo string) bool {
	u := &w.sbomUpload
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.checked {
		return u.ok
	}
	status, _, err := w.oaCall(ctx, http.MethodPost, uploadPath(repo, ""), []byte("{}"))
	if err != nil {
		w.debugf("sbom: could not ask OpenArtifact for its SBOM upload: %v", err)
		return false
	}
	u.checked, u.ok = true, status == http.StatusBadRequest
	w.debugf("sbom: OpenArtifact's SBOM upload available: %v (HTTP %d)", u.ok, status)
	return u.ok
}

func uploadPath(repo, digest string) string {
	return fmt.Sprintf("/api/v1/repositories/%s/sbom/upload?digest=%s", url.PathEscape(repo), url.QueryEscape(digest))
}

// proxySBOMRepo returns OA_PROXY_SBOM_REPO when SBOMs can be pushed to it.
func (w *ScannerWorker) proxySBOMRepo(ctx context.Context) string {
	repo := w.cfg.ProxySBOMRepo
	if repo == "" {
		return ""
	}
	why := ""
	info, err := w.repositoryInfo(ctx, repo)
	switch {
	case err != nil:
		why = err.Error()
	case !strings.EqualFold(info.RepoType, "hosted") || !strings.EqualFold(info.Format, "docker"):
		why = fmt.Sprintf("it must be a hosted docker repository, not %s %s", info.RepoType, info.Format)
	case !w.cfg.SBOMPush:
		why = "pushing SBOMs is disabled (OA_SBOM_PUSH=false)"
	default:
		return repo
	}
	if w.warnOnce("proxysbom|" + repo) {
		logWarn("OA_PROXY_SBOM_REPO=%s can't be used: %s", repo, why)
	}
	return ""
}

// whyNoProxySBOM tells why the images of a proxy repository get no SBOM.
func (w *ScannerWorker) whyNoProxySBOM() string {
	switch {
	case !w.cfg.GenerateSBOM:
		return "set OA_GENERATE_SBOM=true to create SBOMs for them"
	case !slices.Contains(w.cfg.SBOMGenerators, "syft"):
		return "only the syft generator can create SBOMs for them, and OA_SBOM_GENERATORS leaves it out"
	default:
		return "this OpenArtifact version has no SBOM upload; upgrade it, or set OA_PROXY_SBOM_REPO to a hosted docker repository for their SBOMs and scans"
	}
}

// storeProxySBOM stores the SBOM of an image in a proxy repository and returns
// where it went.
func (w *ScannerWorker) storeProxySBOM(ctx context.Context, job ScanJob, doc []byte, source string) (string, error) {
	if job.UploadSBOM {
		status, body, err := w.oaCall(ctx, http.MethodPost, uploadPath(job.Repo, job.ArtifactID), doc)
		if err != nil {
			return "", err
		}
		if status != http.StatusCreated {
			return "", fmt.Errorf("SBOM upload: HTTP %d: %s", status, strings.TrimSpace(string(body)))
		}
		return "uploaded to " + job.Repo, nil
	}

	image, err := w.parseRepo(w.imageRepo(job))
	if err != nil {
		return "", err
	}
	store, err := w.parseRepo(fmt.Sprintf("%s/%s/%s/%s", w.cfg.Registry, job.StoreRepo, strings.ToLower(job.Repo), job.imagePath()))
	if err != nil {
		return "", err
	}
	opts := w.remoteOpts(ctx)
	// The store has no such image: describe it from the proxy.
	subject, err := remote.Head(image.Digest(job.ArtifactID), opts...)
	if err != nil {
		return "", fmt.Errorf("subject %s: %w", job.ArtifactID, err)
	}
	ref, _, err := pushSBOMReferrerOf(store, *subject, doc, source, opts)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pushed to %s as OCI referrer %s", store, ref), nil
}

// storedSBOM returns the newest JSON SBOM OpenArtifact holds for the image, or
// nil.
func (w *ScannerWorker) storedSBOM(ctx context.Context, job ScanJob) []byte {
	base := fmt.Sprintf("/api/v1/repositories/%s/sbom", url.PathEscape(job.scanRepo()))
	status, body, err := w.oaCall(ctx, http.MethodGet, base+"?artifact_id="+url.QueryEscape(job.ArtifactID), nil)
	if err != nil || status != http.StatusOK {
		w.debugf("sbom: cannot list the SBOMs of %s: HTTP %d, %v", job, status, err)
		return nil
	}
	var list struct {
		Reports []sbomReport `json:"reports"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		w.debugf("sbom: cannot read the SBOMs of %s: %v", job, err)
		return nil
	}
	for _, r := range list.Reports {
		if r.ArtifactID != job.ArtifactID || (r.Format != "cyclonedx" && r.Format != "spdx-json") {
			continue
		}
		doc, err := w.downloadSBOM(ctx, base+"/"+url.PathEscape(r.ID)+"/download")
		if err != nil {
			w.debugf("sbom: cannot download the SBOM %s of %s: %v", r.ID, job, err)
			continue
		}
		return doc
	}
	return nil
}

func (w *ScannerWorker) downloadSBOM(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.cfg.BaseURL+path, nil)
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
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	doc, err := io.ReadAll(io.LimitReader(resp.Body, maxSBOMSize+1))
	if err != nil {
		return nil, err
	}
	if len(doc) > maxSBOMSize {
		return nil, fmt.Errorf("larger than %d bytes", maxSBOMSize)
	}
	return doc, nil
}

// cachedPlatforms returns the platforms of a proxied image that were pulled
// through the proxy. The others are not in OpenArtifact: scanning them would
// download each from the upstream. When none was pulled, such as for an image
// only a chart names, one platform is scanned.
func (w *ScannerWorker) cachedPlatforms(ctx context.Context, job ScanJob, subs []ScanJob) ([]ScanJob, error) {
	var cached []ScanJob
	for _, sub := range subs {
		found := false
		file := sub.imagePath() + "/manifests/" + sub.ArtifactID
		err := w.listPackages(ctx, job.Repo, url.Values{"package_name": {file}}, func(rows []PackageRow) bool {
			found = found || len(rows) > 0
			return !found
		})
		if err != nil {
			return nil, err
		}
		if found {
			cached = append(cached, sub)
		}
	}
	if len(cached) == 0 {
		cached = append(cached, preferredPlatform(subs, sbomFallbackPlatform(w.cfg.Platforms)))
	}
	return cached, nil
}

func preferredPlatform(subs []ScanJob, want v1.Platform) ScanJob {
	for _, sub := range subs {
		if p, err := v1.ParsePlatform(sub.Platform); err == nil && p.Satisfies(want) {
			return sub
		}
	}
	return subs[0]
}
