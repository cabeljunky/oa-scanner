package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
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
	"github.com/google/go-containerregistry/pkg/v1/static"
)

// buildxFixture: what `docker buildx build --sbom=true --provenance=true
// --push` puts in a hosted repository: an index with one platform image and
// a BuildKit attestation manifest holding an SPDX SBOM and SLSA provenance.
type buildxFixture struct {
	oa       *fakeOA
	w        *ScannerWorker
	gen      *fakeSBOM
	repo     name.Repository
	job      ScanJob
	platform string
	index    string
}

func newBuildxFixture(t *testing.T) *buildxFixture {
	t.Helper()
	reg := httptest.NewServer(registry.New())
	t.Cleanup(reg.Close)
	host := strings.TrimPrefix(reg.URL, "http://")

	img, _ := random.Image(64, 1)
	imgDigest, _ := img.Digest()
	sbom := testutil.StatementFor(imgDigest.String(), "https://spdx.dev/Document", map[string]any{
		"spdxVersion": "SPDX-2.3", "name": "oa-scanner",
		"packages": []map[string]any{{"name": "cron", "versionInfo": "v3.0.1", "externalRefs": []map[string]string{
			{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:golang/github.com/robfig/cron/v3@v3.0.1"},
		}}},
	})
	prov := testutil.StatementFor(imgDigest.String(), "https://slsa.dev/provenance/v0.2", map[string]any{"builder": map[string]string{"id": "buildkit"}})
	att, err := mutate.Append(empty.Image,
		mutate.Addendum{Layer: static.NewLayer(sbom, "application/vnd.in-toto+json"), Annotations: map[string]string{"in-toto.io/predicate-type": "https://spdx.dev/Document"}},
		mutate.Addendum{Layer: static.NewLayer(prov, "application/vnd.in-toto+json"), Annotations: map[string]string{"in-toto.io/predicate-type": "https://slsa.dev/provenance/v0.2"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	idx := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: att, Descriptor: v1.Descriptor{
			Platform: &v1.Platform{OS: "unknown", Architecture: "unknown"},
			Annotations: map[string]string{
				"vnd.docker.reference.type":   "attestation-manifest",
				"vnd.docker.reference.digest": imgDigest.String(),
			},
		}},
	)
	repo, _ := name.NewRepository(host+"/at-software/openartifact/oa-scanner", name.Insecure)
	if err := remote.WriteIndex(repo.Tag("20261214-2"), idx); err != nil {
		t.Fatal(err)
	}
	idxDigest, _ := idx.Digest()

	f := &buildxFixture{oa: newFakeOA(t), repo: repo, platform: imgDigest.String(), index: idxDigest.String()}
	f.oa.repoTypes = map[string]string{"at-software": "hosted"}
	// OpenArtifact answers no_sbom until it has ingested the pushed SBOM.
	f.oa.noSBOMCount = map[string]int{f.platform: 1, f.index: 1}
	f.gen = &fakeSBOM{oa: f.oa}
	f.w = newTestWorker(f.oa.srv.URL, func(c *Config) {
		c.Registry = host
		c.RegistryInsecure = true
		c.GenerateSBOM = true
		c.BuildKitAttestations = true
		c.SBOMScanRetries = 3
		c.SBOMScanDelay = time.Millisecond
	})
	f.w.sbomGen = f.gen
	f.job = ScanJob{Repo: "at-software", Name: "at-software/openartifact/oa-scanner", Version: "20261214-2", Ecosystem: "docker", ArtifactID: f.index}
	return f
}

// referrers returns the referrer manifests of digest, keyed by artifact type
// plus predicate type for envelopes (read from each manifest: the test
// registry lists the config media type as artifactType).
func (f *buildxFixture) referrers(t *testing.T, digest string) map[string]*v1.Manifest {
	t.Helper()
	idx, err := remote.Referrers(f.repo.Digest(digest))
	if err != nil {
		t.Fatalf("referrers of %s: %v", digest, err)
	}
	im, _ := idx.IndexManifest()
	out := map[string]*v1.Manifest{}
	for _, d := range im.Manifests {
		img, err := remote.Image(f.repo.Digest(d.Digest.String()))
		if err != nil {
			t.Fatal(err)
		}
		m, _ := img.Manifest()
		key := m.ArtifactType
		if pt := m.Annotations["in-toto.io/predicate-type"]; pt != "" {
			key += " " + pt
		}
		out[key] = m
	}
	return out
}

const (
	dsseSBOM = dsseMediaType + " https://spdx.dev/Document"
	dsseProv = dsseMediaType + " https://slsa.dev/provenance/v0.2"
)

func (f *buildxFixture) layer(t *testing.T, m *v1.Manifest) []byte {
	t.Helper()
	l, err := remote.Layer(f.repo.Digest(m.Layers[0].Digest.String()))
	if err != nil {
		t.Fatal(err)
	}
	rc, _ := l.Uncompressed()
	defer rc.Close()
	var b bytes.Buffer
	_, _ = b.ReadFrom(rc)
	return b.Bytes()
}

func TestBuildKit_AttestationsPublishedAsReferrersAndIndexScanned(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newBuildxFixture(t)

	f.w.triggerScan(context.Background(), f.job)

	// The platform gets BuildKit's SBOM (bare, for ingestion and the scan)
	// and both statements as envelopes (listed as attestations).
	plat := f.referrers(t, f.platform)
	if len(plat) != 3 || plat[spdxJSONMediaType] == nil || plat[dsseSBOM] == nil || plat[dsseProv] == nil {
		t.Fatalf("platform referrers = %v, want the SPDX SBOM and the SBOM and provenance envelopes", plat)
	}
	if doc := f.layer(t, plat[spdxJSONMediaType]); !strings.Contains(string(doc), `"spdxVersion":"SPDX-2.3"`) {
		t.Errorf("SBOM referrer holds %s, want the bare SPDX document", doc)
	}
	var env struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
	}
	_ = json.Unmarshal(f.layer(t, plat[dsseProv]), &env)
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	if env.PayloadType != inTotoPayloadType || !strings.Contains(string(payload), "https://slsa.dev/provenance/v0.2") {
		t.Errorf("provenance envelope = %+v", env)
	}

	// The index (what OpenArtifact shows for the tag) gets the SBOM for the
	// scan and both statements for its attestations list.
	idx := f.referrers(t, f.index)
	if len(idx) != 3 || idx[spdxJSONMediaType] == nil || idx[dsseSBOM] == nil || idx[dsseProv] == nil {
		t.Fatalf("index referrers = %v, want the SBOM and the SBOM and provenance envelopes", idx)
	}

	// No cosign tag, no syft run: BuildKit's SBOM is used.
	for _, d := range []string{f.platform, f.index} {
		if _, err := remote.Head(f.repo.Tag(strings.Replace(d, ":", "-", 1) + ".sbom")); err == nil {
			t.Errorf("an .sbom tag was pushed for %s", d)
		}
	}
	if len(f.gen.generated) != 0 || len(f.gen.attached) != 0 {
		t.Errorf("syft ran: generated=%v attached=%v", f.gen.generated, f.gen.attached)
	}

	// Both the platform and the index are scanned.
	var scanned []string
	f.oa.mu.Lock()
	for _, b := range f.oa.bodies {
		scanned = append(scanned, b["artifact_id"].(string))
	}
	f.oa.mu.Unlock()
	sort.Strings(scanned)
	if want := sorted(f.platform, f.index); strings.Join(scanned, ",") != strings.Join(want, ",") {
		t.Errorf("scanned %v, want platform and index %v", scanned, want)
	}

	out := buf.String()
	for _, want := range []string{
		"[INFO]  Published the BuildKit sbom of at-software/openartifact/oa-scanner@20261214-2 [linux/amd64] as OCI referrers: SBOM of " + shortDigest(f.platform) + " (sha256:",
		"[INFO]  Published the BuildKit provenance of at-software/openartifact/oa-scanner@20261214-2 [linux/amd64] as OCI referrers: attestation of " + shortDigest(f.platform),
		"attestation of " + shortDigest(f.index),
		"[INFO]  Attached SBOM to at-software/openartifact/oa-scanner@20261214-2 (index " + f.index + ", from the SBOMs of 1 platforms) as OCI referrer sha256:",
		"[INFO]  Scan started for at-software/openartifact/oa-scanner@20261214-2 [linux/amd64]",
		"[INFO]  Scan started for at-software/openartifact/oa-scanner@20261214-2 -> HTTP 200",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "[WARN]") || strings.Contains(out, "[ERROR]") {
		t.Errorf("unexpected warning or error\n%s", out)
	}

	// A second run (next sweep) pushes nothing new.
	f.w.scanned.reset()
	f.w.triggerScan(context.Background(), f.job)
	if n := len(f.referrers(t, f.platform)) + len(f.referrers(t, f.index)); n != 6 {
		t.Errorf("referrers after a second run = %d, want still 6", n)
	}
}

func TestBuildKit_Disabled(t *testing.T) {
	f := newBuildxFixture(t)
	f.w.cfg.BuildKitAttestations = false
	f.w.cfg.GenerateSBOM = false

	f.w.triggerScan(context.Background(), f.job)

	if n := len(f.referrers(t, f.platform)); n != 0 {
		t.Errorf("OA_SBOM_BUILDKIT=false: %d referrers pushed", n)
	}
}

func TestWebhook_UnlistedDigestIsNotAWarning(t *testing.T) {
	buf := testutil.CaptureLog(t)
	oa := newFakeOA(t)
	w := newTestWorker(oa.srv.URL)

	// The BuildKit attestation manifest arrives as its own upload event but
	// is not a row of the package listing.
	w.triggerScan(context.Background(), ScanJob{Repo: "at-software", Name: "at-software/openartifact/oa-scanner", Version: "sha256:" + digestA})

	if strings.Contains(buf.String(), "[WARN]") {
		t.Errorf("an unlisted digest is handled with its image, not a warning\n%s", buf.String())
	}
}

func TestMergeSBOMs(t *testing.T) {
	a := cdx(2)
	if got := mergeSBOMs([][]byte{a}); !bytes.Equal(got, a) {
		t.Error("a single SBOM must be used as it is")
	}
	b := []byte(`{"bomFormat":"CycloneDX","components":[{"name":"x","version":"1","purl":"pkg:npm/x@1"}]}`)
	merged := mergeSBOMs([][]byte{a, b, b})
	comps := componentsFromSBOM(merged)
	if len(comps) != 3 {
		t.Errorf("merged components = %v, want 3 (union by purl)", comps)
	}
	if sbomMediaType(merged) != cycloneDXMediaType {
		t.Error("merged SBOM must be CycloneDX")
	}
}

func TestWebhook_IgnoresOwnReferrerPush(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newBuildxFixture(t)
	f.w.cfg.Debug = true

	ref, created, err := pushSBOMReferrer(f.repo, f.platform, []byte(`{"spdxVersion":"SPDX-2.3"}`), "test", nil)
	if err != nil || !created {
		t.Fatalf("push: %v (created=%v)", err, created)
	}

	body := `{"event":"artifact.uploaded","repository":"at-software","artifact":{"name":"at-software/openartifact/oa-scanner","version":"` + ref + `"}}`
	rec := httptest.NewRecorder()
	f.w.handleWebhook(rec, httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(body)))

	if rec.Code != http.StatusAccepted || len(f.w.queue) != 0 {
		t.Errorf("status %d, queued %d; the scanner's own referrer must not be queued", rec.Code, len(f.w.queue))
	}
	if !strings.Contains(buf.String(), "(referrer pushed by oa-scanner)") || strings.Contains(buf.String(), "[INFO]  Queued") {
		t.Errorf("unexpected log\n%s", buf.String())
	}

	// Another digest is still queued.
	other := strings.Replace(body, ref, "sha256:"+digestA, 1)
	f.w.handleWebhook(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(other)))
	if len(f.w.queue) != 1 {
		t.Errorf("queued %d, want the unknown digest queued", len(f.w.queue))
	}
}
