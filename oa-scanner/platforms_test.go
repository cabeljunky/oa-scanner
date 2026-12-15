package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"oa-scanner/internal/testutil"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

func TestParsePlatforms(t *testing.T) {
	for _, all := range []string{"", "all", " ALL "} {
		if ps, err := parsePlatforms(all); err != nil || ps != nil {
			t.Errorf("%q = %v, %v; want all (nil)", all, ps, err)
		}
	}
	ps, err := parsePlatforms("linux/amd64, linux/arm64/v8")
	if err != nil || platformsString(ps) != "linux/amd64,linux/arm64/v8" {
		t.Errorf("got %v, %v", ps, err)
	}
	if _, err := parsePlatforms("linux"); err == nil {
		t.Error("expected error for platform without architecture")
	}
}

// multiPlatformFixture: an in-memory OpenArtifact registry holding an index
// with linux/amd64, linux/arm64 and a BuildKit attestation manifest.
type multiPlatformFixture struct {
	oa       *fakeOA
	w        *ScannerWorker
	gen      *fakeSBOM
	job      ScanJob
	amd, arm string // platform digests
	index    string
}

func newMultiPlatformFixture(t *testing.T) *multiPlatformFixture {
	t.Helper()
	reg := httptest.NewServer(registry.New())
	t.Cleanup(reg.Close)
	host := strings.TrimPrefix(reg.URL, "http://")

	amd, _ := random.Image(64, 1)
	arm, _ := random.Image(64, 1)
	att, _ := random.Image(64, 1)
	idx := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}}},
		mutate.IndexAddendum{Add: att, Descriptor: v1.Descriptor{
			Platform:    &v1.Platform{OS: "unknown", Architecture: "unknown"},
			Annotations: map[string]string{"vnd.docker.reference.type": "attestation-manifest"},
		}},
	)
	ref, _ := name.NewTag(host+"/your-software-repo/bitbetter/api:2026.11.0", name.Insecure)
	if err := remote.WriteIndex(ref, idx); err != nil {
		t.Fatal(err)
	}

	f := &multiPlatformFixture{oa: newFakeOA(t)}
	d, _ := amd.Digest()
	f.amd = d.String()
	d, _ = arm.Digest()
	f.arm = d.String()
	d, _ = idx.Digest()
	f.index = d.String()

	f.oa.repoTypes = map[string]string{"your-software-repo": "hosted"}
	f.gen = &fakeSBOM{oa: f.oa}
	f.w = newTestWorker(f.oa.srv.URL, func(c *Config) {
		c.Registry = host
		c.RegistryInsecure = true
		c.SBOMScanRetries = 2
		c.SBOMScanDelay = time.Millisecond
	})
	f.w.sbomGen = f.gen
	f.job = ScanJob{Repo: "your-software-repo", Name: "bitbetter/api", Version: "2026.11.0", Ecosystem: "docker", ArtifactID: f.index}
	return f
}

func (f *multiPlatformFixture) scannedDigests() []string {
	f.oa.mu.Lock()
	defer f.oa.mu.Unlock()
	var out []string
	for _, b := range f.oa.bodies {
		out = append(out, b["artifact_id"].(string))
	}
	sort.Strings(out)
	return out
}

func sorted(s ...string) []string { sort.Strings(s); return s }

func TestMultiPlatform_ScansEachPlatform(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newMultiPlatformFixture(t)

	f.w.triggerScan(context.Background(), f.job)

	if got, want := f.scannedDigests(), sorted(f.amd, f.arm, f.index); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("scanned %v, want the two platform digests and the index %v (not the attestation)", got, want)
	}
	out := buf.String()
	for _, want := range []string{
		"[INFO]  your-software-repo/bitbetter/api@2026.11.0 is a multi-platform image: scanning 2 platforms (linux/amd64, linux/arm64/v8)",
		"[INFO]  Scan started for your-software-repo/bitbetter/api@2026.11.0 [linux/amd64]",
		"[INFO]  Scan started for your-software-repo/bitbetter/api@2026.11.0 [linux/arm64/v8]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}
}

func TestMultiPlatform_FilteredByOAPlatforms(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newMultiPlatformFixture(t)
	f.w.cfg.Platforms, _ = parsePlatforms("linux/arm64")

	f.w.triggerScan(context.Background(), f.job)

	if got, want := f.scannedDigests(), sorted(f.arm, f.index); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("scanned %v, want only arm64 and the index %v", got, want)
	}
	if !strings.Contains(buf.String(), "scanning 1 platforms (linux/arm64/v8), skipping linux/amd64 (OA_PLATFORMS=linux/arm64)") {
		t.Errorf("missing filter message\n%s", buf.String())
	}
}

func TestMultiPlatform_NoMatchingPlatform(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newMultiPlatformFixture(t)
	f.w.cfg.Platforms, _ = parsePlatforms("linux/s390x")

	f.w.triggerScan(context.Background(), f.job)

	if n := len(f.scannedDigests()); n != 0 {
		t.Errorf("scanned %d, want 0", n)
	}
	if !strings.Contains(buf.String(), "none of its platforms (linux/amd64, linux/arm64/v8) is selected by OA_PLATFORMS=linux/s390x") {
		t.Errorf("missing warning\n%s", buf.String())
	}
}

func TestMultiPlatform_SBOMPerPlatform(t *testing.T) {
	f := newMultiPlatformFixture(t)
	f.oa.noSBOM = map[string]bool{f.amd: true, f.arm: true}
	f.w.cfg.GenerateSBOM = true

	f.w.triggerScan(context.Background(), f.job)

	want := sorted(
		f.w.cfg.Registry+"/your-software-repo/bitbetter/api@"+f.amd,
		f.w.cfg.Registry+"/your-software-repo/bitbetter/api@"+f.arm,
	)
	got := append([]string(nil), f.gen.generated...)
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("SBOMs generated for %v, want one per platform %v", got, want)
	}
	if n := len(f.scannedDigests()); n != 3 {
		t.Errorf("successful scans = %d, want 3 (two platforms and the index)", n)
	}
}

func TestMultiPlatform_PlatformRowNotScannedTwice(t *testing.T) {
	f := newMultiPlatformFixture(t)
	f.w.triggerScan(context.Background(), f.job)
	// The listing may also hold the platform manifest as its own row.
	f.w.triggerScan(context.Background(), ScanJob{Repo: "your-software-repo", Name: "bitbetter/api", Version: f.amd, Ecosystem: "docker", ArtifactID: f.amd})

	if n := len(f.scannedDigests()); n != 3 {
		t.Errorf("scans = %d, want 3 (amd64 not scanned twice in one sweep)", n)
	}

	// A new sweep scans again.
	f.w.scanned.reset()
	f.w.triggerScan(context.Background(), f.job)
	if n := len(f.scannedDigests()); n != 6 {
		t.Errorf("scans after a new sweep = %d, want 6", n)
	}
}

func TestMultiPlatform_SinglePlatformImageUnchanged(t *testing.T) {
	f := newMultiPlatformFixture(t)
	f.w.triggerScan(context.Background(), ScanJob{Repo: "your-software-repo", Name: "bitbetter/api", Version: "amd", Ecosystem: "docker", ArtifactID: f.amd})
	if got := f.scannedDigests(); len(got) != 1 || got[0] != f.amd {
		t.Errorf("scanned %v, want [%s]", got, f.amd)
	}
}

func TestMultiPlatform_RegistryUnreachableFallsBack(t *testing.T) {
	f := newMultiPlatformFixture(t)
	f.w.cfg.Registry = "127.0.0.1:1" // nothing listens
	f.w.cfg.RetryMax = 0

	f.w.triggerScan(context.Background(), f.job)
	if got := f.scannedDigests(); len(got) != 1 || got[0] != f.index {
		t.Errorf("scanned %v, want the index digest as a single image", got)
	}
}

// ---------------------------------------------------------------------------
// Locating the image in the registry
// ---------------------------------------------------------------------------

// locateFixture: an in-memory OpenArtifact registry, a fake API and a fake
// SBOM generator; the image is pushed at path with tag 2026.11.0.
func locateFixture(t *testing.T, path string) (*ScannerWorker, *fakeOA, *fakeSBOM, string) {
	t.Helper()
	reg := httptest.NewServer(registry.New())
	t.Cleanup(reg.Close)
	host := strings.TrimPrefix(reg.URL, "http://")

	img, _ := random.Image(64, 1)
	ref, _ := name.NewTag(host+"/"+path+":2026.11.0", name.Insecure)
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	d, _ := img.Digest()

	oa := newFakeOA(t)
	oa.repoTypes = map[string]string{"your-software-repo": "hosted"}
	gen := &fakeSBOM{oa: oa}
	w := newTestWorker(oa.srv.URL, func(c *Config) {
		c.Registry = host
		c.RegistryInsecure = true
		c.GenerateSBOM = true
		c.SBOMScanRetries = 2
		c.SBOMScanDelay = time.Millisecond
	})
	w.sbomGen = gen
	return w, oa, gen, d.String()
}

func TestLocateImage_NameIncludesRepository(t *testing.T) {
	// Pushed as openartifact:8080/your-software-repo/bitbetter/identity; the listing
	// names it "your-software-repo/bitbetter/identity".
	w, oa, gen, digest := locateFixture(t, "your-software-repo/bitbetter/identity")
	oa.noSBOM = map[string]bool{digest: true}

	w.triggerScan(context.Background(), ScanJob{Repo: "your-software-repo", Name: "your-software-repo/bitbetter/identity", Version: "2026.11.0", Ecosystem: "docker", ArtifactID: digest})

	want := w.cfg.Registry + "/your-software-repo/bitbetter/identity@" + digest
	if len(gen.generated) != 1 || gen.generated[0] != want {
		t.Errorf("SBOM generated for %v, want [%s]", gen.generated, want)
	}
	if oa.scanCount() != 1 {
		t.Errorf("scans = %d, want 1", oa.scanCount())
	}
}

func TestLocateImage_ListingDigestIsNotTheManifest(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, gen, manifest := locateFixture(t, "your-software-repo/your-software-repo/bitbetter/identity")
	oa.noSBOM = map[string]bool{manifest: true}
	listing := "sha256:" + digestA // e.g. the sha256 of another file

	w.triggerScan(context.Background(), ScanJob{Repo: "your-software-repo", Name: "your-software-repo/bitbetter/identity", Version: "2026.11.0", Ecosystem: "docker", ArtifactID: listing})

	if len(gen.generated) != 1 || !strings.HasSuffix(gen.generated[0], "@"+manifest) {
		t.Errorf("SBOM generated for %v, want the manifest digest %s", gen.generated, manifest)
	}
	if len(oa.bodies) == 0 || oa.bodies[len(oa.bodies)-1]["artifact_id"] != manifest {
		t.Errorf("scan requested for %v, want artifact_id %s", oa.bodies, manifest)
	}
	if !strings.Contains(buf.String(), "resolved by tag") || !strings.Contains(buf.String(), "-> "+manifest) {
		t.Errorf("missing resolution message\n%s", buf.String())
	}
}

func TestLocateImage_NotInRegistry(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, gen, _ := locateFixture(t, "your-software-repo/other/image")
	listing := "sha256:" + digestA
	oa.noSBOM = map[string]bool{listing: true}

	w.triggerScan(context.Background(), ScanJob{Repo: "your-software-repo", Name: "your-software-repo/bitbetter/identity", Version: "2026.11.0", Ecosystem: "docker", ArtifactID: listing})

	if len(gen.generated) != 0 {
		t.Errorf("no SBOM can be generated for a missing image, got %v", gen.generated)
	}
	out := buf.String()
	for _, want := range []string{
		"[WARN]  Image your-software-repo/bitbetter/identity@2026.11.0 not found in the OpenArtifact registry (tried ",
		w.cfg.Registry + "/your-software-repo/your-software-repo/bitbetter/identity@" + listing,
		w.cfg.Registry + "/your-software-repo/bitbetter/identity:2026.11.0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "[ERROR]") {
		t.Errorf("no pull error expected\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// Attachments listed as packages
// ---------------------------------------------------------------------------

func TestScanJobFor_SkipsAttachmentTags(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	for _, tag := range []string{"sha256-" + hex + ".sbom", "sha256-" + hex + ".sig", "sha256-" + hex + ".att"} {
		_, reason := scanJobFor("your-software-repo", PackageRow{Name: "ahdapa", Version: tag, Format: "docker", SHA256: hex})
		if !strings.Contains(reason, "SBOM tags") {
			t.Errorf("%s: reason %q, want it skipped as an attachment tag", tag, reason)
		}
	}
	if _, reason := scanJobFor("your-software-repo", PackageRow{Name: "ahdapa", Version: "sha256-" + hex, Format: "docker", SHA256: hex}); reason != "" {
		t.Errorf("a plain tag that looks like a digest was skipped: %q", reason)
	}
}

func TestScanImage_SkipsNonImageManifest(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, gen, _ := locateFixture(t, "your-software-repo/ahdapa")
	w.cfg.Debug = true
	sbom := testutil.LayerImage(t, []byte(`{"bomFormat":"CycloneDX"}`), "application/vnd.cyclonedx+json")
	ref, _ := name.NewTag(w.cfg.Registry+"/your-software-repo/ahdapa:2026.11.0-sbom", name.Insecure)
	if err := remote.Write(ref, sbom); err != nil {
		t.Fatal(err)
	}
	d, _ := sbom.Digest()

	w.triggerScan(context.Background(), ScanJob{Repo: "your-software-repo", Name: "ahdapa", Version: d.String(), Ecosystem: "docker", ArtifactID: d.String()})

	if oa.scanCount() != 0 || len(gen.generated) != 0 {
		t.Errorf("scans = %d, SBOMs generated = %v; want neither for an SBOM artifact", oa.scanCount(), gen.generated)
	}
	if want := "layer media type application/vnd.cyclonedx+json"; !strings.Contains(buf.String(), want) {
		t.Errorf("missing %q\n%s", want, buf.String())
	}
}

func TestWebhook_IgnoresAttachmentTag(t *testing.T) {
	oa := newFakeOA(t)
	w := newTestWorker(oa.srv.URL)
	body := `{"repository":"your-software-repo","artifact":{"name":"ahdapa","version":"sha256-` + strings.Repeat("ab", 32) + `.sbom"}}`
	w.handleWebhook(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(body)))
	if n := len(w.queue); n != 0 {
		t.Errorf("queued %d jobs for an SBOM tag webhook, want 0", n)
	}
}

func TestScanJobString_NoDoubledRepo(t *testing.T) {
	cases := map[string]ScanJob{
		"your-software-repo/ahdapa@1":                           {Repo: "your-software-repo", Name: "your-software-repo/ahdapa", Version: "1"},
		"your-software-repo/ahdapa@1 [linux/amd64]":             {Repo: "your-software-repo", Name: "ahdapa", Version: "1", Platform: "linux/amd64"},
		"your-software-repo/your-software-repo/bitbetter/api@1": {Repo: "your-software-repo", Name: "your-software-repo/your-software-repo/bitbetter/api", Version: "1"},
		"docker-io/postgres@16":                                 {Repo: "docker-io", Name: "postgres", Version: "16"},
	}
	for want, job := range cases {
		if got := job.String(); got != want {
			t.Errorf("String() = %q, want %q", got, want)
		}
	}
}
