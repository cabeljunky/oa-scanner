package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"oa-scanner/internal/testutil"

	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// cdx returns a CycloneDX SBOM with n npm components.
func cdx(n int) []byte {
	comps := make([]map[string]any, n)
	for i := range comps {
		comps[i] = map[string]any{"type": "library", "name": fmt.Sprintf("pkg%d", i), "version": "1.0.0", "purl": fmt.Sprintf("pkg:npm/pkg%d@1.0.0", i)}
	}
	b, _ := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": comps})
	return b
}

func depsOf(t *testing.T, oa *fakeOA) []map[string]any {
	t.Helper()
	oa.mu.Lock()
	defer oa.mu.Unlock()
	var entries []map[string]any
	if v := oa.props["row-1"]["dependencies"]; v != "" {
		if err := json.Unmarshal([]byte(v), &entries); err != nil {
			t.Fatalf("dependencies property is not JSON: %v", err)
		}
	}
	return entries
}

func TestComponentsFromSBOM(t *testing.T) {
	nested, _ := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "components": []map[string]any{
		{"name": "a", "version": "1", "purl": "pkg:npm/a@1", "components": []map[string]any{{"name": "b", "version": "2", "purl": "pkg:npm/b@2"}}},
		{"name": "no-purl", "version": "1"},
		{"name": "a-again", "purl": "pkg:npm/a@1"},
	}})
	spdx, _ := json.Marshal(map[string]any{"spdxVersion": "SPDX-2.3", "packages": []map[string]any{
		{"name": "openssl", "versionInfo": "3.0.11", "externalRefs": []map[string]string{{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:deb/debian/openssl@3.0.11"}}},
		{"name": "image-root"},
	}})
	inToto := testutil.Statement("https://spdx.dev/Document", json.RawMessage(spdx))

	tests := map[string]struct {
		doc  []byte
		want string
	}{
		"cyclonedx nested, deduped, purl only": {nested, "pkg:npm/a@1,pkg:npm/b@2"},
		"spdx":                                 {spdx, "pkg:deb/debian/openssl@3.0.11"},
		"spdx in an in-toto statement":         {inToto, "pkg:deb/debian/openssl@3.0.11"},
		"not an SBOM":                          {[]byte(`{"foo":1}`), ""},
	}
	for name, tt := range tests {
		var purls []string
		for _, c := range componentsFromSBOM(tt.doc) {
			purls = append(purls, c.PURL)
		}
		if got := strings.Join(purls, ","); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

func TestSBOMFunction_SmallSBOMGoesThroughOpenArtifact(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, gen, job := oaSBOMWorker(t, 0)
	gen.doc = cdx(3)

	w.triggerScan(context.Background(), job)

	if len(gen.attached) != 0 {
		t.Errorf("nothing may be pushed when OpenArtifact's SBOM function works, pushed %v", gen.attached)
	}
	if n := len(depsOf(t, oa)); n != 3 {
		t.Errorf("dependencies property has %d entries, want 3", n)
	}
	if oa.scanCount() != 1 {
		t.Errorf("scans = %d, want 1", oa.scanCount())
	}
	if !strings.Contains(buf.String(), "through OpenArtifact (3 components from syft via the dependencies property; report 3 components); nothing pushed") {
		t.Errorf("missing message\n%s", buf.String())
	}
}

func TestSBOMFunction_TooLargeIsPushed(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, gen, job := oaSBOMWorker(t, 0)
	gen.doc = cdx(200) // ~10 KB of dependencies: over the 4096-byte property limit

	w.triggerScan(context.Background(), job)

	if len(gen.attached) != 1 || oa.scanCount() != 1 {
		t.Errorf("pushed=%v scans=%d; a large SBOM must be pushed as a referrer", gen.attached, oa.scanCount())
	}
	if len(depsOf(t, oa)) != 0 {
		t.Error("the property must not be touched when the SBOM does not fit")
	}
	if !strings.Contains(buf.String(), "Pushing the syft SBOM of your-software-repo/bitbetter/api@2026.11.0 as an OCI referrer: OpenArtifact's SBOM function can't be used (200 components need") {
		t.Errorf("missing reason\n%s", buf.String())
	}
}

func TestSBOMFunction_KeepsExistingDependencies(t *testing.T) {
	w, oa, gen, job := oaSBOMWorker(t, 0)
	oa.props = map[string]map[string]string{"row-1": {"dependencies": `[{"name":"custom","version":"1","purl":"pkg:generic/custom@1"}]`, "build": "42"}}
	gen.doc = cdx(2)
	w.cfg.SBOMGenerators = []string{"syft"} // the existing entry alone would satisfy OpenArtifact's plain generator

	w.triggerScan(context.Background(), job)

	entries := depsOf(t, oa)
	if len(entries) != 3 || entries[0]["purl"] != "pkg:generic/custom@1" {
		t.Errorf("dependencies = %v, want the existing entry kept plus 2", entries)
	}
	if oa.props["row-1"]["build"] != "42" {
		t.Error("other properties must stay")
	}
}

func TestSBOMFunction_RestoresPropertyAndPushesWhenAttachFails(t *testing.T) {
	w, oa, gen, job := oaSBOMWorker(t, 0)
	const original = `[{"name":"custom","purl":"pkg:generic/custom@1"}]`
	oa.props = map[string]map[string]string{"row-1": {"dependencies": original}}
	oa.oaAttachStatus = http.StatusConflict // no OPENARTIFACT_SECRET_KEY
	gen.doc = cdx(2)

	w.triggerScan(context.Background(), job)

	if got := oa.props["row-1"]["dependencies"]; got != original {
		t.Errorf("dependencies = %s, want it restored to %s", got, original)
	}
	if len(gen.attached) != 1 {
		t.Errorf("should fall back to pushing, pushed %v", gen.attached)
	}
}

func TestSBOMFunction_NoPushWhenDisabled(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, gen, job := oaSBOMWorker(t, 0)
	w.cfg.SBOMPush = false
	gen.doc = cdx(200)

	w.triggerScan(context.Background(), job)

	if len(gen.attached) != 0 || oa.scanCount() != 0 {
		t.Errorf("OA_SBOM_PUSH=false: pushed=%v scans=%d", gen.attached, oa.scanCount())
	}
	if !strings.Contains(buf.String(), "pushing SBOMs is disabled (OA_SBOM_PUSH=false)") {
		t.Errorf("missing warning\n%s", buf.String())
	}
}

func TestSBOMFunction_PlatformJobIsPushed(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, _, gen, job := oaSBOMWorker(t, 0)
	job.Platform = "linux/arm64"
	gen.doc = cdx(3)

	w.triggerScan(context.Background(), job)

	if len(gen.attached) != 1 {
		t.Errorf("platform SBOMs cannot go through OpenArtifact; pushed %v", gen.attached)
	}
	if !strings.Contains(buf.String(), "OpenArtifact attaches its SBOM to the tag's image, not to platform linux/arm64") {
		t.Errorf("missing reason\n%s", buf.String())
	}
}

func TestSBOMFunction_OriginSBOMNotCopied(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newOriginFixture(t, "hosted")
	f.job.RowID = "row-1"
	f.oa.oaRowDigest = map[string]string{"row-1": f.digest}
	f.push(f.originRepo().Tag("2026.11.0"), f.image)
	f.push(f.oaRepo().Tag("2026.11.0"), f.image)

	// The origin publishes a signed, small SBOM (Sigstore bundle referrer).
	spdx := map[string]any{"spdxVersion": "SPDX-2.3", "packages": []map[string]any{
		{"name": "openssl", "versionInfo": "3.0.11", "externalRefs": []map[string]string{{"referenceType": "purl", "referenceLocator": "pkg:deb/debian/openssl@3.0.11"}}},
	}}
	bundle, _ := json.Marshal(map[string]any{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{"publicKey": map[string]string{"hint": "test"}},
		"dsseEnvelope":         json.RawMessage(f.signer.SignedDSSE(testutil.StatementFor(f.digest, "https://spdx.dev/Document", spdx))),
	})
	f.pushReferrer(bundle, "application/vnd.dev.sigstore.bundle.v0.3+json")

	if !f.w.syncOrigin(context.Background(), f.job) {
		t.Error("the origin SBOM should be provided")
	}
	refs, err := remote.Referrers(f.oaRepo().Digest(f.digest))
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := refs.IndexManifest(); len(m.Manifests) != 0 {
		t.Errorf("the SBOM referrer must not be copied when OpenArtifact's function takes it, got %d referrers", len(m.Manifests))
	}
	if !strings.Contains(buf.String(), "1 components from the origin "+f.origin+"/bitbetter/api via the dependencies property") {
		t.Errorf("missing message\n%s", buf.String())
	}
}
