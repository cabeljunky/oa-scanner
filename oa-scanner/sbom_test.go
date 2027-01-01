package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"oa-scanner/internal/testutil"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

func TestSBOM_GeneratedAttachedAndRescanned(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, gen := sbomWorker(t, "hosted")

	w.triggerScan(context.Background(), imageJob)

	wantRef := "openartifact:8080/your-software-repo/your-software-repo/bitbetter/api@sha256:" + digestA
	if len(gen.generated) != 1 || gen.generated[0] != wantRef {
		t.Errorf("generated = %v, want [%s]", gen.generated, wantRef)
	}
	if len(gen.attached) != 1 {
		t.Errorf("attached = %v", gen.attached)
	}
	if oa.scanCount() != 1 {
		t.Errorf("successful scans = %d, want 1 (after the SBOM was attached)", oa.scanCount())
	}
	out := buf.String()
	for _, want := range []string{
		"[INFO]  Generating SBOM with syft for your-software-repo/bitbetter/api@2026.11.0 (" + wantRef + ")",
		"[INFO]  Attached SBOM to your-software-repo/bitbetter/api@2026.11.0 as OCI referrer sha256:" + digestB + " of openartifact:8080/your-software-repo/your-software-repo/bitbetter/api@sha256:" + digestA + " (42 packages)",
		"[INFO]  Scan started for your-software-repo/bitbetter/api@2026.11.0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "[WARN]") || strings.Contains(out, "[ERROR]") {
		t.Errorf("unexpected warning/error\n%s", out)
	}
}

func TestSBOM_RepoTypeLookedUpOnceAndCached(t *testing.T) {
	w, _, _ := sbomWorker(t, "hosted")
	if typ, err := w.repositoryType(context.Background(), "your-software-repo"); err != nil || typ != "hosted" {
		t.Fatalf("repositoryType = %q, %v", typ, err)
	}
	if v, ok := w.repoInfo.Load("your-software-repo"); !ok || v.(Repository).RepoType != "hosted" {
		t.Errorf("repository not cached: %v", v)
	}
}

func TestSBOM_ProxyRepositoryWithoutStoreIsSkipped(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, gen := sbomWorker(t, "proxy")
	w.triggerScan(context.Background(), imageJob)

	if len(gen.generated) != 0 || oa.scanCount() != 0 {
		t.Errorf("generated=%v scans=%d", gen.generated, oa.scanCount())
	}
	if !strings.Contains(buf.String(), `Images in proxy repository "your-software-repo" have no SBOM and are not scanned: this OpenArtifact version has no SBOM upload; upgrade it, or set OA_PROXY_SBOM_REPO`) {
		t.Errorf("missing proxy warning\n%s", buf.String())
	}
}

func TestSBOM_OncePerDigest(t *testing.T) {
	w, oa, gen := sbomWorker(t, "hosted")
	oa.noSBOM["sha256:"+digestB] = true
	gen.genErr = errors.New("pull failed")

	// Two tags of the same image + one failing generation: no endless retries.
	w.triggerScan(context.Background(), imageJob)
	other := imageJob
	other.Version = "latest"
	w.triggerScan(context.Background(), other)

	if len(gen.generated) != 1 {
		t.Errorf("generated %d times for one digest, want 1: %v", len(gen.generated), gen.generated)
	}
}

func TestSBOM_GenerationFailureIsReported(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, gen := sbomWorker(t, "hosted")
	gen.genErr = errors.New("pull image: unauthorized")

	w.triggerScan(context.Background(), imageJob)
	out := buf.String()
	if !strings.Contains(out, "[ERROR] SBOM generation failed for your-software-repo/bitbetter/api@2026.11.0: pull image: unauthorized") {
		t.Errorf("missing error\n%s", out)
	}
	if !strings.Contains(out, "no SBOM could be generated and attached") || oa.scanCount() != 0 {
		t.Errorf("expected final 422 warning\n%s", out)
	}
}

func TestSBOM_DisabledGivesHint(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, _, gen := sbomWorker(t, "hosted")
	w.cfg.GenerateSBOM = false

	w.triggerScan(context.Background(), imageJob)
	if len(gen.generated) != 0 {
		t.Error("must not generate when disabled")
	}
	if !strings.Contains(buf.String(), "set OA_GENERATE_SBOM=true") {
		t.Errorf("missing hint\n%s", buf.String())
	}
}

func TestRegistryFromURL(t *testing.T) {
	tests := []struct {
		in       string
		host     string
		insecure bool
	}{
		{"http://openartifact:8080", "openartifact:8080", true},
		{"https://artifacts.example.com", "artifacts.example.com", false},
		{"https://example.com/artifacts", "example.com", false},
	}
	for _, tt := range tests {
		host, insecure := registryFromURL(tt.in)
		if host != tt.host || insecure != tt.insecure {
			t.Errorf("%s -> %q,%v want %q,%v", tt.in, host, insecure, tt.host, tt.insecure)
		}
	}
}

// ---------------------------------------------------------------------------
// Real syft + registry round trip against an in-memory OCI registry
// ---------------------------------------------------------------------------

func TestSyftGenerator_RoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("pulls and catalogs an image")
	}
	// A registry that, like OpenArtifact, requires the token flow and sends a
	// relative realm.
	reg := testutil.RelativeRealmRegistry(t)
	host := strings.TrimPrefix(reg.URL, "http://")

	gen := &syftGenerator{registry: host, insecure: true, username: "oa-scanner", token: "oa-token", platform: v1.Platform{OS: "linux", Architecture: "amd64"}}
	repo, digest := testutil.PushNPMImage(t, host, gen.remoteOpts(context.Background())...)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	sbom, packages, err := gen.Generate(ctx, repo+"@"+digest)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	var doc struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			PURL    string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(sbom, &doc); err != nil {
		t.Fatalf("SBOM is not JSON: %v", err)
	}
	found := false
	for _, c := range doc.Components {
		if c.PURL == "pkg:npm/left-pad@1.3.0" {
			found = true
		}
	}
	if doc.BOMFormat != "CycloneDX" || !found || packages == 0 {
		t.Fatalf("SBOM format=%q packages=%d left-pad found=%v", doc.BOMFormat, packages, found)
	}

	referrer, err := gen.Attach(ctx, repo, digest, sbom)
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	if !strings.HasPrefix(referrer, "sha256:") {
		t.Errorf("referrer = %q, want a manifest digest", referrer)
	}
	repoRef, _ := name.NewRepository(repo, name.Insecure)

	// No cosign tag is added to the image.
	if _, err := remote.Head(repoRef.Tag(strings.Replace(digest, ":", "-", 1)+".sbom"), gen.remoteOpts(ctx)...); err == nil {
		t.Error("a sha256-<hex>.sbom tag was pushed; the SBOM must be a referrer")
	}

	// The referrer: OCI manifest with subject = image, one CycloneDX layer.
	idx, err := remote.Referrers(repoRef.Digest(digest), gen.remoteOpts(ctx)...)
	if err != nil {
		t.Fatalf("referrers: %v", err)
	}
	im, _ := idx.IndexManifest()
	// (The test registry reports the config media type as artifactType; the
	// manifest's own artifactType is checked below.)
	if len(im.Manifests) != 1 || im.Manifests[0].Digest.String() != referrer {
		t.Fatalf("referrers = %+v", im.Manifests)
	}
	img, err := remote.Image(repoRef.Digest(referrer), gen.remoteOpts(ctx)...)
	if err != nil {
		t.Fatalf("pull SBOM referrer: %v", err)
	}
	m, _ := img.Manifest()
	if string(m.MediaType) != "application/vnd.oci.image.manifest.v1+json" || m.ArtifactType != cycloneDXMediaType || len(m.Layers) != 1 || string(m.Layers[0].MediaType) != cycloneDXMediaType ||
		m.Subject == nil || m.Subject.Digest.String() != digest {
		t.Errorf("manifest = %+v", m)
	}

	// Attaching the same SBOM again pushes nothing new.
	if again, err := gen.Attach(ctx, repo, digest, sbom); err != nil || again != referrer {
		t.Errorf("second Attach = %q, %v; want the same referrer", again, err)
	}
	layers, _ := img.Layers()
	rc, _ := layers[0].Uncompressed()
	defer rc.Close()
	var got bytes.Buffer
	_, _ = got.ReadFrom(rc)
	if !bytes.Equal(got.Bytes(), sbom) {
		t.Error("layer content differs from the generated SBOM")
	}
}

func TestFixRealm(t *testing.T) {
	base, _ := url.Parse("http://openartifact:8080/v2/repo/manifests/x")
	tests := []struct{ in, want string }{
		{`Bearer realm="/v2/token",service="openartifact"`, `Bearer realm="http://openartifact:8080/v2/token",service="openartifact"`},
		{`Bearer realm="openartifact:8080/v2/token",service="oa"`, `Bearer realm="http://openartifact:8080/v2/token",service="oa"`},
		{`Bearer realm="",service="oa"`, `Bearer realm="http://openartifact:8080/v2/token",service="oa"`},
		{`Bearer realm="https://auth.example.com/token",service="oa"`, `Bearer realm="https://auth.example.com/token",service="oa"`},
		{`Basic realm="openartifact"`, `Basic realm="openartifact"`},
		{`Bearer service="oa"`, `Bearer service="oa"`},
	}
	for _, tt := range tests {
		if got := fixRealm(tt.in, base); got != tt.want {
			t.Errorf("fixRealm(%s)\n got %s\nwant %s", tt.in, got, tt.want)
		}
	}
}

func TestRealmFixTransport_ReproducesFieldErrorAndFixesIt(t *testing.T) {
	reg := testutil.RelativeRealmRegistry(t)
	host := strings.TrimPrefix(reg.URL, "http://")
	gen := &syftGenerator{registry: host, insecure: true, username: "oa-scanner", token: "oa-token"}
	repo, digest := testutil.PushNPMImage(t, host, gen.remoteOpts(context.Background())...)
	ref, _ := name.NewDigest(repo+"@"+digest, name.Insecure)

	// Without the fix: the error seen in production.
	_, err := remote.Get(ref, remote.WithAuth(&authn.Basic{Username: "x", Password: "oa-token"}))
	if err == nil || !strings.Contains(err.Error(), `realm scheme "" not allowed`) {
		t.Fatalf("expected the realm error without the fix, got %v", err)
	}
	// With the fix.
	if _, err := remote.Get(ref, gen.remoteOpts(context.Background())...); err != nil {
		t.Fatalf("with realm fix: %v", err)
	}
}

func TestPullImage_SelectsPlatform(t *testing.T) {
	reg := httptest.NewServer(registry.New())
	defer reg.Close()
	host := strings.TrimPrefix(reg.URL, "http://")

	amd, _ := random.Image(64, 1)
	arm, _ := random.Image(64, 1)
	att, _ := random.Image(64, 1)
	idx := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: att, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "unknown", Architecture: "unknown"}, Annotations: map[string]string{"vnd.docker.reference.type": "attestation-manifest"}}},
		mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
	ref, _ := name.NewTag(host+"/multi:1", name.Insecure)
	if err := remote.WriteIndex(ref, idx); err != nil {
		t.Fatal(err)
	}

	for platform, want := range map[string]v1.Image{"linux/arm64": arm, "linux/amd64": amd, "linux/s390x": amd /* not present: first real image */} {
		p, _ := v1.ParsePlatform(platform)
		got, err := pullImage(ref, *p, nil)
		if err != nil {
			t.Fatalf("%s: %v", platform, err)
		}
		gd, _ := got.Digest()
		wd, _ := want.Digest()
		if gd != wd {
			t.Errorf("%s: got %s, want %s", platform, gd, wd)
		}
	}
}

func TestProxyNoSBOM_WarnsOncePerRepository(t *testing.T) {
	buf := testutil.CaptureLog(t)
	oa := newFakeOA(t)
	oa.repoTypes = map[string]string{"dhi-io": "proxy"}
	oa.noSBOM = map[string]bool{"sha256:" + digestA: true, "sha256:" + digestB: true}
	w := newTestWorker(oa.srv.URL, func(c *Config) { c.GenerateSBOM = true })
	w.sbomGen = &fakeSBOM{oa: oa}

	for _, d := range []string{digestA, digestB} {
		w.triggerScan(context.Background(), ScanJob{Repo: "dhi-io", Name: "debian-base", Version: "sha256:" + d, Ecosystem: "docker", ArtifactID: "sha256:" + d})
	}
	out := buf.String()
	if n := strings.Count(out, "[WARN]"); n != 1 {
		t.Errorf("want 1 warning for the whole repository, got %d\n%s", n, out)
	}
	if !strings.Contains(out, `Images in proxy repository "dhi-io" have no SBOM and are not scanned`) {
		t.Errorf("missing proxy scan warning\n%s", out)
	}
}
