package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"oa-scanner/internal/testutil"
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
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

func TestParseOrigins(t *testing.T) {
	got, err := parseOrigins("your-software-repo=ghcr.io , mirror=https://registry.example.com/team/")
	if err != nil {
		t.Fatal(err)
	}
	if got["your-software-repo"] != "ghcr.io" || got["mirror"] != "registry.example.com/team" {
		t.Errorf("origins = %v", got)
	}
	for _, bad := range []string{"your-software-repo", "=ghcr.io", "repo="} {
		if _, err := parseOrigins(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestUpstreamImageRepo(t *testing.T) {
	tests := []struct{ upstream, image, want string }{
		{"https://dhi.io", "nginx", "dhi.io/nginx"},
		{"https://registry-1.docker.io", "nginx", "index.docker.io/nginx"},
		{"https://ghcr.io/v2/", "org/app", "ghcr.io/org/app"},
		{"https://registry.example.com/mirror", "app", "registry.example.com/mirror/app"},
	}
	for _, tt := range tests {
		got, err := upstreamImageRepo(tt.upstream, tt.image)
		if err != nil || got != tt.want {
			t.Errorf("%s + %s = %q, %v; want %q", tt.upstream, tt.image, got, err, tt.want)
		}
	}
	if _, err := upstreamImageRepo("::", "x"); err == nil {
		t.Error("expected error for invalid URL")
	}
}

func TestDecodeStatement(t *testing.T) {
	st := testutil.Statement("https://slsa.dev/provenance/v1", map[string]string{"k": "v"})
	bundle, _ := json.Marshal(map[string]any{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "dsseEnvelope": json.RawMessage(testutil.DSSE(st))})
	for name, data := range map[string][]byte{"raw": st, "dsse": testutil.DSSE(st), "bundle": bundle} {
		got, ok := decodeStatement(data)
		if !ok || got.PredicateType != "https://slsa.dev/provenance/v1" {
			t.Errorf("%s: %+v %v", name, got, ok)
		}
	}
	if _, ok := decodeStatement([]byte(`{"spdxVersion":"SPDX-2.3"}`)); ok {
		t.Error("a bare SBOM is not a statement")
	}
}

func TestVEXStatementsFrom(t *testing.T) {
	atts := []attachment{
		{Verified: true, statements: []inTotoStatement{{PredicateType: "https://openvex.dev/ns/v0.2.0", Predicate: testutil.MustJSON(testutil.OpenVEXDoc)}}},
		{Verified: false, statements: []inTotoStatement{{PredicateType: "https://openvex.dev/ns/v0.2.0", Predicate: testutil.MustJSON(map[string]any{
			"statements": []map[string]any{{"vulnerability": "CVE-2099-9999", "status": "fixed"}}, // unverified: ignored
		})}}},
	}
	got := vexStatementsFrom(atts, "sha256:abc", "dhi.io/nginx@sha256:abc")
	if len(got) != 2 {
		t.Fatalf("statements = %+v", got)
	}
	if got[0].VulnID != "CVE-2024-0001" || got[0].Justification != "vulnerable_code_not_in_execute_path" || got[0].ArtifactID != "sha256:abc" {
		t.Errorf("first = %+v", got[0])
	}
	if got[1].VulnID != "CVE-2024-0002" || got[1].Status != "fixed" || got[1].Justification != "" {
		t.Errorf("second = %+v", got[1])
	}
	if !strings.Contains(got[0].ImpactStatement, "imported by oa-scanner from dhi.io/nginx@sha256:abc") {
		t.Errorf("impact statement = %q", got[0].ImpactStatement)
	}
}

// ---------------------------------------------------------------------------
// Registry fixtures
// ---------------------------------------------------------------------------

type originFixture struct {
	t        *testing.T
	origin   string // host of the origin registry
	oaReg    string // host of the OpenArtifact registry
	oa       *fakeOA
	w        *ScannerWorker
	image    v1.Image
	digest   string
	job      ScanJob
	imageRef string // image name inside the repository
	signer   *testutil.Signer
}

func newOriginFixture(t *testing.T, repoType string) *originFixture {
	t.Helper()
	originSrv := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
	t.Cleanup(originSrv.Close)
	oaSrv := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
	t.Cleanup(oaSrv.Close)

	f := &originFixture{
		t:        t,
		origin:   strings.TrimPrefix(originSrv.URL, "http://"),
		oaReg:    strings.TrimPrefix(oaSrv.URL, "http://"),
		imageRef: "bitbetter/api",
		signer:   testutil.NewSigner(t),
	}
	f.oa = newFakeOA(t)
	f.oa.repoTypes = map[string]string{"your-software-repo": repoType}
	f.oa.repoUpstream = map[string]string{"your-software-repo": originSrv.URL}

	img, err := random.Image(256, 1)
	if err != nil {
		t.Fatal(err)
	}
	f.image = img
	d, _ := img.Digest()
	f.digest = d.String()
	f.job = ScanJob{Repo: "your-software-repo", Name: f.imageRef, Version: "2026.11.0", Ecosystem: "docker", ArtifactID: f.digest}

	f.w = newTestWorker(f.oa.srv.URL, func(c *Config) {
		c.OriginSync = true
		c.Registry = f.oaReg
		c.RegistryInsecure = true
		c.Origins = map[string]string{"your-software-repo": f.origin}
		c.VerifySignatures = true
		c.SBOMScanRetries = 3
		c.SBOMScanDelay = time.Millisecond
	})
	f.trustOrigin(f.signer.KeyFile)
	return f
}

// trustOrigin configures the trusted key for the origin registry.
func (f *originFixture) trustOrigin(keyFile string) {
	f.w.trust = &trustStore{sources: []trustKeySource{{Prefix: f.origin, Source: keyFile}}}
}

func (f *originFixture) originRepo() name.Repository {
	r, _ := name.NewRepository(f.origin+"/"+f.imageRef, name.Insecure)
	return r
}

func (f *originFixture) oaRepo() name.Repository {
	r, _ := name.NewRepository(f.oaReg+"/your-software-repo/"+f.imageRef, name.Insecure)
	return r
}

func (f *originFixture) push(ref name.Reference, img v1.Image) {
	f.t.Helper()
	if err := remote.Write(ref, img); err != nil {
		f.t.Fatalf("push %s: %v", ref, err)
	}
}

// publishAtOrigin pushes the image plus a signed cosign signature, a signed
// cosign attestation tag (provenance + OpenVEX) and a signed SBOM referrer
// (Sigstore bundle).
func (f *originFixture) publishAtOrigin() {
	f.publishAtOriginWith(f.signer, f.digest)
}

// publishAtOriginWith signs with signer and makes the attestations name
// subjectDigest (normally the image digest).
func (f *originFixture) publishAtOriginWith(signer *testutil.Signer, subjectDigest string) {
	repo := f.originRepo()
	f.push(repo.Tag("2026.11.0"), f.image)
	prefix := strings.Replace(f.digest, ":", "-", 1)

	payload := testutil.SimpleSigning(subjectDigest)
	sigImg, _ := mutate.Append(empty.Image, mutate.Addendum{
		Layer:       static.NewLayer(payload, "application/vnd.dev.cosign.simplesigning.v1+json"),
		Annotations: map[string]string{cosignSignatureAnnotation: signer.Sign(payload)},
	})
	f.push(repo.Tag(prefix+".sig"), mutate.MediaType(sigImg, types.OCIManifestSchema1))

	att, _ := mutate.Append(empty.Image,
		mutate.Addendum{Layer: static.NewLayer(signer.SignedDSSE(testutil.StatementFor(subjectDigest, "https://slsa.dev/provenance/v1", map[string]string{"builder": "ci"})), "application/vnd.dsse.envelope.v1+json")},
		mutate.Addendum{Layer: static.NewLayer(signer.SignedDSSE(testutil.StatementFor(subjectDigest, "https://openvex.dev/ns/v0.2.0", testutil.OpenVEXDoc)), "application/vnd.dsse.envelope.v1+json")},
	)
	f.push(repo.Tag(prefix+".att"), mutate.MediaType(att, types.OCIManifestSchema1))

	bundle, _ := json.Marshal(map[string]any{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{"publicKey": map[string]string{"hint": "test"}},
		"dsseEnvelope":         json.RawMessage(signer.SignedDSSE(testutil.StatementFor(subjectDigest, "https://spdx.dev/Document", map[string]any{"spdxVersion": "SPDX-2.3"}))),
	})
	f.pushReferrer(bundle, "application/vnd.dev.sigstore.bundle.v0.3+json")
}

// pushReferrer pushes content as an OCI referrer of the image at the origin.
func (f *originFixture) pushReferrer(content []byte, artifactType string) {
	repo := f.originRepo()
	desc, err := remote.Get(repo.Digest(f.digest))
	if err != nil {
		f.t.Fatal(err)
	}
	ref := mutate.ConfigMediaType(testutil.LayerImage(f.t, content, artifactType), types.MediaType(artifactType))
	ref = mutate.Subject(ref, desc.Descriptor).(v1.Image)
	d, _ := ref.Digest()
	f.push(repo.Digest(d.String()), ref)
}

// ---------------------------------------------------------------------------
// Sync behaviour
// ---------------------------------------------------------------------------

func TestSyncOrigin_HostedCopiesMissingAndImportsVEX(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newOriginFixture(t, "hosted")
	f.publishAtOrigin()
	f.push(f.oaRepo().Tag("2026.11.0"), f.image) // image in OpenArtifact, no attachments

	if !f.w.syncOrigin(context.Background(), f.job) {
		t.Error("syncOrigin should report that an SBOM was added")
	}

	prefix := strings.Replace(f.digest, ":", "-", 1)
	for _, tag := range []string{prefix + ".sig", prefix + ".att"} {
		if !testutil.TagExists(t, f.oaRepo().Tag(tag)) {
			t.Errorf("tag %s not copied", tag)
		}
	}
	refs, err := remote.Referrers(f.oaRepo().Digest(f.digest))
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := refs.IndexManifest(); len(m.Manifests) != 1 {
		t.Errorf("referrers in OpenArtifact = %d, want 1 (the SBOM)", len(m.Manifests))
	}

	if got := len(f.oa.vex[f.digest]); got != 2 {
		t.Errorf("VEX statements = %d, want 2: %+v", got, f.oa.vex[f.digest])
	}

	out := buf.String()
	for _, want := range []string{
		"[INFO]  Origin " + f.origin + "/bitbetter/api@" + f.digest + " has 1 provenance, 1 sbom, 1 signature, 1 vex (4 of 4 verified)",
		"[INFO]  Copied 3 attachments from " + f.origin + "/bitbetter/api to " + f.oaReg + "/your-software-repo/bitbetter/api (0 already present)",
		"[INFO]  VEX import for your-software-repo/bitbetter/api@2026.11.0 from " + f.origin + "/bitbetter/api@" + f.digest + ": 2 applied, 0 unchanged",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}
}

func TestSyncOrigin_SecondRunIsIdempotent(t *testing.T) {
	f := newOriginFixture(t, "hosted")
	f.publishAtOrigin()
	f.push(f.oaRepo().Tag("2026.11.0"), f.image)
	f.w.syncOrigin(context.Background(), f.job)

	// Same worker: claimed, nothing happens.
	putsBefore := f.oa.vexPuts
	if f.w.syncOrigin(context.Background(), f.job) || f.oa.vexPuts != putsBefore {
		t.Error("second sync in the same run should be a no-op")
	}

	// Fresh worker (restart): everything already present, VEX unchanged.
	buf := testutil.CaptureLog(t)
	w2 := newTestWorker(f.oa.srv.URL, func(c *Config) { *c = f.w.cfg })
	w2.trust = f.w.trust
	if w2.syncOrigin(context.Background(), f.job) {
		t.Error("no SBOM should be added when it is already present")
	}
	if f.oa.vexPuts != putsBefore {
		t.Errorf("VEX re-written: %d puts, want %d", f.oa.vexPuts, putsBefore)
	}
	if out := buf.String(); strings.Contains(out, "Copied") || !strings.Contains(out, "0 applied, 2 unchanged") {
		t.Errorf("unexpected output\n%s", out)
	}
}

func TestSyncOrigin_ProxyReportsAndImportsVEXOnly(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newOriginFixture(t, "proxy")
	f.publishAtOrigin()

	if f.w.syncOrigin(context.Background(), f.job) {
		t.Error("nothing can be added to a proxy repository")
	}
	if testutil.TagExists(t, f.oaRepo().Tag(strings.Replace(f.digest, ":", "-", 1)+".sig")) {
		t.Error("must not write into a proxy repository")
	}
	if got := len(f.oa.vex[f.digest]); got != 2 {
		t.Errorf("VEX statements = %d, want 2", got)
	}
	out := buf.String()
	for _, want := range []string{
		"has 1 provenance, 1 sbom, 1 signature, 1 vex (4 of 4 verified)",
		`proxy repository "your-software-repo" is read-only in OpenArtifact`,
		"2 applied, 0 unchanged",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}
}

func TestSyncOrigin_DigestNotAtOrigin(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newOriginFixture(t, "hosted")
	f.push(f.originRepo().Tag("other"), testutil.RandomImage(t)) // origin has another image only

	if f.w.syncOrigin(context.Background(), f.job) {
		t.Error("nothing to add")
	}
	if !strings.Contains(buf.String(), "does not have "+f.digest+"; nothing to sync") {
		t.Errorf("missing message\n%s", buf.String())
	}
}

func TestSyncOrigin_HostedWithoutMappingIsSkipped(t *testing.T) {
	f := newOriginFixture(t, "hosted")
	f.w.cfg.Origins = map[string]string{}
	f.publishAtOrigin()
	if f.w.syncOrigin(context.Background(), f.job) || f.oa.vexPuts != 0 {
		t.Error("hosted repository without OA_ORIGINS entry must be skipped")
	}
}

func TestSyncOrigin_BuildKitSBOMIsPublishedAsReferrer(t *testing.T) {
	f := newOriginFixture(t, "hosted")

	// docker buildx: index with the image and an attestation manifest
	// holding an in-toto SPDX statement.
	sbomStatement := testutil.Statement("https://spdx.dev/Document", map[string]any{"spdxVersion": "SPDX-2.3", "name": "api"})
	attImg, _ := mutate.Append(empty.Image, mutate.Addendum{
		Layer:       static.NewLayer(sbomStatement, "application/vnd.in-toto+json"),
		Annotations: map[string]string{"in-toto.io/predicate-type": "https://spdx.dev/Document"},
	})
	imgDigest, _ := f.image.Digest()
	idx := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: f.image, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: attImg, Descriptor: v1.Descriptor{
			Platform:    &v1.Platform{OS: "unknown", Architecture: "unknown"},
			Annotations: map[string]string{"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": imgDigest.String()},
		}},
	)
	idxDigest, _ := idx.Digest()
	for _, repo := range []name.Repository{f.originRepo(), f.oaRepo()} {
		if err := remote.WriteIndex(repo.Tag("2026.11.0"), idx); err != nil {
			t.Fatal(err)
		}
	}
	f.job.ArtifactID = idxDigest.String()
	f.w.cfg.ImportUnsigned = true // BuildKit attestations are unsigned

	if !f.w.syncOrigin(context.Background(), f.job) {
		t.Fatal("BuildKit SBOM should be published")
	}
	if _, err := remote.Head(f.oaRepo().Tag(strings.Replace(idxDigest.String(), ":", "-", 1) + ".sbom")); err == nil {
		t.Error("an .sbom tag was pushed; the SBOM must be a referrer")
	}
	refs, err := remote.Referrers(f.oaRepo().Digest(idxDigest.String()))
	if err != nil {
		t.Fatalf("referrers: %v", err)
	}
	im, _ := refs.IndexManifest()
	if len(im.Manifests) != 1 {
		t.Fatalf("referrers = %+v, want one SBOM", im.Manifests)
	}
	img, err := remote.Image(f.oaRepo().Digest(im.Manifests[0].Digest.String()))
	if err != nil {
		t.Fatalf("SBOM referrer missing: %v", err)
	}
	if m, _ := img.Manifest(); m.ArtifactType != spdxJSONMediaType {
		t.Errorf("artifactType = %q, want %s", m.ArtifactType, spdxJSONMediaType)
	}
	layers, _ := img.Layers()
	rc, _ := layers[0].Uncompressed()
	defer rc.Close()
	var got bytes.Buffer
	_, _ = got.ReadFrom(rc)
	if !strings.Contains(got.String(), `"spdxVersion":"SPDX-2.3"`) {
		t.Errorf("SBOM referrer content = %s", got.String())
	}
}

func TestTriggerScan_OriginSBOMThenRescan(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newOriginFixture(t, "hosted")
	f.publishAtOrigin()
	f.push(f.oaRepo().Tag("2026.11.0"), f.image)
	f.oa.noSBOMCount = map[string]int{f.digest: 1} // ingestion takes one attempt

	f.w.triggerScan(context.Background(), f.job)

	if f.oa.scanCount() != 1 {
		t.Errorf("scans = %d, want 1", f.oa.scanCount())
	}
	out := buf.String()
	if !strings.Contains(out, "Copied 3 attachments") || !strings.Contains(out, "[INFO]  Scan started for your-software-repo/bitbetter/api@2026.11.0") {
		t.Errorf("unexpected output\n%s", out)
	}
	if strings.Contains(out, "Generating SBOM") {
		t.Error("syft must not run when the origin provides an SBOM")
	}
}

func TestTriggerScan_OriginSyncDisabledByDefault(t *testing.T) {
	f := newOriginFixture(t, "hosted")
	f.w.cfg.OriginSync = false
	f.publishAtOrigin()
	f.w.triggerScan(context.Background(), f.job)
	if f.oa.vexPuts != 0 || testutil.TagExists(t, f.oaRepo().Tag(strings.Replace(f.digest, ":", "-", 1)+".sig")) {
		t.Error("origin sync must be opt-in")
	}
}
