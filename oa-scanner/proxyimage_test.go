package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"oa-scanner/internal/testutil"
)

const proxySBOMDoc = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"zlib","version":"1.3","purl":"pkg:deb/debian/zlib1g@1.3"}]}`

// proxyFixture is the multi-platform image in a proxy repository. pulled are
// the manifests the package listing has, as "tag" or digest.
func proxyFixture(t *testing.T, upload bool, pulled func(*multiPlatformFixture) []string) *multiPlatformFixture {
	t.Helper()
	f := newMultiPlatformFixture(t)
	f.oa.repoTypes["your-software-repo"] = "proxy"
	f.oa.noSBOM = map[string]bool{f.amd: true, f.arm: true, f.index: true}
	if upload {
		f.oa.uploads = map[string][]byte{}
	}
	f.w.cfg.GenerateSBOM = true
	f.gen.doc = []byte(proxySBOMDoc)
	for _, ref := range pulled(f) {
		digest := f.index
		if strings.HasPrefix(ref, "sha256:") {
			digest = ref
		}
		f.oa.packages["your-software-repo"] = append(f.oa.packages["your-software-repo"], map[string]string{
			"id": ref, "name": "bitbetter/api/manifests/" + ref, "version": "", "format": "docker", "sha256": strings.TrimPrefix(digest, "sha256:"),
		})
	}
	return f
}

func TestProxyImage_SweepUploadsSBOMAndScansPulledPlatforms(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := proxyFixture(t, true, func(f *multiPlatformFixture) []string { return []string{"2026.11.0", f.arm} })
	f.oa.repos = []Repository{{Name: "your-software-repo", Format: "docker", RepoType: "proxy"}}

	f.w.runFullScan(context.Background())
	for _, job := range drain(f.w.queue) {
		f.w.triggerScan(context.Background(), job)
	}

	if got, want := f.scannedDigests(), sorted(f.arm, f.index); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("scanned %v, want the pulled platform and the index %v\n%s", got, want, buf)
	}
	if len(f.gen.generated) != 1 || !strings.HasSuffix(f.gen.generated[0], "@"+f.arm) {
		t.Errorf("images pulled for an SBOM: %v, want only %s", f.gen.generated, f.arm)
	}
	if len(f.gen.attached) != 0 || len(f.oa.oaGenerated) != 0 {
		t.Errorf("nothing can be attached in a proxy: pushed %v, generated %v", f.gen.attached, f.oa.oaGenerated)
	}
	for _, digest := range []string{f.arm, f.index} {
		if string(f.oa.uploads[digest]) != proxySBOMDoc {
			t.Errorf("SBOM uploaded for %s = %q", digest, f.oa.uploads[digest])
		}
	}
	for _, s := range f.oa.scans {
		if !strings.HasPrefix(s, "your-software-repo/") {
			t.Errorf("scan stored in %s, want the proxy repository", s)
		}
	}
	if out := buf.String(); strings.Contains(out, "[WARN]") || strings.Contains(out, "[ERROR]") || !strings.Contains(out, "(1 repositories queued: 0 hosted, 1 proxy)") {
		t.Errorf("unexpected log\n%s", out)
	}
}

func TestProxyImage_NoPlatformPulled(t *testing.T) {
	for platforms, want := range map[string]func(*multiPlatformFixture) string{
		"all":         func(f *multiPlatformFixture) string { return f.amd },
		"linux/arm64": func(f *multiPlatformFixture) string { return f.arm },
	} {
		f := proxyFixture(t, true, func(*multiPlatformFixture) []string { return []string{"2026.11.0"} })
		f.w.cfg.Platforms, _ = parsePlatforms(platforms)

		f.w.triggerScan(context.Background(), f.job)

		if len(f.gen.generated) != 1 || !strings.HasSuffix(f.gen.generated[0], "@"+want(f)) {
			t.Errorf("OA_PLATFORMS=%s: images pulled %v, want only %s", platforms, f.gen.generated, want(f))
		}
	}
}

func TestProxyImage_StoredSBOMIsReused(t *testing.T) {
	f := proxyFixture(t, true, func(f *multiPlatformFixture) []string { return []string{"2026.11.0", f.amd} })
	f.oa.noSBOM = nil

	f.w.triggerScan(context.Background(), f.job)

	if len(f.gen.generated) != 0 || len(f.oa.uploads) != 0 || f.oa.scanCount() != 2 {
		t.Errorf("generated %v, uploaded %d, scans %d; want a scan of the platform and the index only", f.gen.generated, len(f.oa.uploads), f.oa.scanCount())
	}
}

func TestProxyImage_WaitsForOpenArtifactsOwnScan(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, _, digest := locateFixture(t, "your-software-repo/library/app")
	oa.repoTypes["your-software-repo"] = "proxy"
	oa.uploads, oa.noSBOM = map[string][]byte{}, map[string]bool{digest: true}
	oa.busyScans = 4 // more than SBOMScanRetries

	w.triggerScan(context.Background(), ScanJob{Repo: "your-software-repo", Name: "library/app", Version: "2026.11.0", Ecosystem: "docker", ArtifactID: digest})

	if oa.scanCount() != 1 || strings.Contains(buf.String(), "[ERROR]") {
		t.Errorf("scans = %d, want 1 after the running one\n%s", oa.scanCount(), buf)
	}
}

func TestProxyImage_FallsBackToHostedRepository(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, gen, digest := locateFixture(t, "your-software-repo/library/app")
	oa.repoTypes = map[string]string{"your-software-repo": "proxy", "proxy-sboms": "hosted"}
	oa.repoFormats = map[string]string{"proxy-sboms": "docker"}
	oa.noSBOMCount = map[string]int{digest: 1}
	gen.doc = []byte(proxySBOMDoc)
	w.cfg.ProxySBOMRepo = "proxy-sboms"
	job := ScanJob{Repo: "your-software-repo", Name: "library/app", Version: "2026.11.0", Ecosystem: "docker", ArtifactID: digest}

	w.triggerScan(context.Background(), job)

	if len(oa.scans) != 1 || oa.scans[0] != "proxy-sboms/docker:"+digest {
		t.Errorf("scans = %v, want one in proxy-sboms\n%s", oa.scans, buf)
	}
	store, _ := name.NewRepository(w.cfg.Registry+"/proxy-sboms/your-software-repo/library/app", name.Insecure)
	pushed, err := remote.Catalog(context.Background(), store.Registry)
	if err != nil || !strings.Contains(strings.Join(pushed, " "), "proxy-sboms/your-software-repo/library/app") {
		t.Errorf("repositories in the registry: %v, %v; want the SBOM in %s", pushed, err, store)
	}
	if out := buf.String(); !strings.Contains(out, "stored in repository proxy-sboms") || strings.Contains(out, "[WARN]") {
		t.Errorf("unexpected log\n%s", out)
	}
}

func TestProxyImage_FallbackIsFreshPerStore(t *testing.T) {
	w, oa, _, digest := locateFixture(t, "your-software-repo/library/app")
	oa.repoTypes = map[string]string{"your-software-repo": "proxy", "proxy-sboms": "hosted"}
	oa.repoFormats = map[string]string{"proxy-sboms": "docker"}
	w.cfg.ProxySBOMRepo, w.cfg.ScanCron, w.cfg.CronEnabled = "proxy-sboms", "0 0 1 1 *", true
	oa.storedScans = map[string][]map[string]any{"proxy-sboms": {
		{"artifact_id": digest, "scanner": "osv", "scan_status": "completed", "scanned_at": time.Now().Format(time.RFC3339)},
	}}

	w.triggerScan(context.Background(), ScanJob{Repo: "your-software-repo", Name: "library/app", Version: "2026.11.0", Ecosystem: "docker", ArtifactID: digest, SkipIfFresh: true})

	if oa.scanCount() != 0 {
		t.Errorf("scanned %v again after a restart", oa.scans)
	}
}

func TestProxySBOMRepo_MustTakePushes(t *testing.T) {
	for _, tt := range []struct {
		name, repoType, format, want string
		noPush                       bool
	}{
		{name: "proxy", repoType: "proxy", format: "docker", want: "not proxy docker"},
		{name: "other format", repoType: "hosted", format: "npm", want: "not hosted npm"},
		{name: "missing", want: "returned HTTP 404"},
		{name: "push disabled", repoType: "hosted", format: "docker", noPush: true, want: "OA_SBOM_PUSH=false"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			buf := testutil.CaptureLog(t)
			oa := newFakeOA(t)
			if tt.repoType != "" {
				oa.repoTypes = map[string]string{"store": tt.repoType}
				oa.repoFormats = map[string]string{"store": tt.format}
			}
			w := newTestWorker(oa.srv.URL, func(c *Config) { c.ProxySBOMRepo, c.SBOMPush = "store", !tt.noPush })

			for range 2 {
				if got := w.proxySBOMRepo(context.Background()); got != "" {
					t.Errorf("proxySBOMRepo = %q, want none", got)
				}
			}
			if out := buf.String(); strings.Count(out, "[WARN]") != 1 || !strings.Contains(out, tt.want) {
				t.Errorf("want one warning with %q\n%s", tt.want, out)
			}
		})
	}
}

func TestProxyImage_UploadRefused(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, _, digest := locateFixture(t, "your-software-repo/library/app")
	oa.repoTypes["your-software-repo"] = "proxy"
	oa.noSBOM = map[string]bool{digest: true}
	w.sbomUpload = uploadSupport{checked: true, ok: true} // the fake answers 404 to the upload

	w.triggerScan(context.Background(), ScanJob{Repo: "your-software-repo", Name: "library/app", Version: "2026.11.0", Ecosystem: "docker", ArtifactID: digest})

	if out := buf.String(); oa.scanCount() != 0 || !strings.Contains(out, "SBOM upload: HTTP 404") {
		t.Errorf("scans = %d, want none and the reason in the log\n%s", oa.scanCount(), out)
	}
}
