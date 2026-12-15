package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"oa-scanner/internal/testutil"
	"os"
	"strings"
	"testing"
)

func TestParseTrustKeys(t *testing.T) {
	got, err := parseTrustKeys("dhi.io=https://keys.example/dhi.pub, ghcr.io/your-software-repo/=/keys/at.pub,*=/keys/all.pub")
	if err != nil {
		t.Fatal(err)
	}
	want := []trustKeySource{
		{Prefix: "dhi.io", Source: "https://keys.example/dhi.pub"},
		{Prefix: "ghcr.io/your-software-repo", Source: "/keys/at.pub"},
		{Prefix: "*", Source: "/keys/all.pub"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	if _, err := parseTrustKeys("dhi.io"); err == nil {
		t.Error("expected error")
	}
}

func TestTrustStore_PrefixMatchingAndURL(t *testing.T) {
	signer := testutil.NewSigner(t)
	pemBytes, _ := os.ReadFile(signer.KeyFile)
	fetches := 0
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		fetches++
		_, _ = rw.Write(pemBytes)
	}))
	defer srv.Close()

	ts := &trustStore{sources: []trustKeySource{
		{Prefix: "dhi.io", Source: srv.URL + "/dhi.pub"},
		{Prefix: "ghcr.io/your-software-repo", Source: signer.KeyFile},
	}}
	ctx := context.Background()
	for origin, want := range map[string]int{
		"dhi.io/nginx":                         1,
		"dhi.io.evil.com/nginx":                0, // prefix must end at a path boundary
		"ghcr.io/your-software-repo/api":       1,
		"ghcr.io/your-software-repo-other/api": 0,
		"docker.io/library/nginx":              0,
	} {
		keys, errs := ts.keysFor(ctx, origin)
		if len(keys) != want || len(errs) != 0 {
			t.Errorf("%s: %d keys (%v), want %d", origin, len(keys), errs, want)
		}
	}
	ts.keysFor(ctx, "dhi.io/python")
	if fetches != 1 {
		t.Errorf("key URL fetched %d times, want 1 (cached)", fetches)
	}

	bad := &trustStore{sources: []trustKeySource{{Prefix: "*", Source: "/does/not/exist.pub"}}}
	if keys, errs := bad.keysFor(ctx, "x/y"); len(keys) != 0 || len(errs) != 1 {
		t.Errorf("missing key file: keys=%d errs=%v", len(keys), errs)
	}
}

func TestVerifySignature_KeyTypes(t *testing.T) {
	msg := []byte("payload")
	h := sha256.Sum256(msg)

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	pkcs1, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, h[:])
	pss, _ := rsa.SignPSS(rand.Reader, rsaKey, crypto.SHA256, h[:], nil)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ec := testutil.NewSigner(t)
	ecSig, _ := base64.StdEncoding.DecodeString(ec.Sign(msg))

	tests := []struct {
		name string
		key  crypto.PublicKey
		sig  []byte
	}{
		{"rsa pkcs1v15", &rsaKey.PublicKey, pkcs1},
		{"rsa pss", &rsaKey.PublicKey, pss},
		{"ed25519", edPub, ed25519.Sign(edPriv, msg)},
		{"ecdsa p256", &ec.Key.PublicKey, ecSig},
	}
	for _, tt := range tests {
		if !verifySignature([]crypto.PublicKey{tt.key}, msg, tt.sig) {
			t.Errorf("%s: valid signature rejected", tt.name)
		}
		if verifySignature([]crypto.PublicKey{tt.key}, []byte("tampered"), tt.sig) {
			t.Errorf("%s: tampered message accepted", tt.name)
		}
	}
}

func TestParsePublicKey_Formats(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)})
	if _, err := parsePublicKey(pkcs1); err != nil {
		t.Errorf("PKCS#1: %v", err)
	}
	if _, err := parsePublicKey([]byte("not a key")); err == nil {
		t.Error("expected error for non-PEM input")
	}
}

func TestVerifyLayer(t *testing.T) {
	good := testutil.NewSigner(t)
	other := testutil.NewSigner(t)
	keys := []crypto.PublicKey{&good.Key.PublicKey}
	const digest = "sha256:" + digestA

	sigPayload := testutil.SimpleSigning(digest)
	stmt := testutil.StatementFor(digest, "https://openvex.dev/ns/v0.2.0", testutil.OpenVEXDoc)

	keylessBundle, _ := json.Marshal(map[string]any{
		"verificationMaterial": map[string]any{"certificate": map[string]string{"rawBytes": "MIIB"}},
		"dsseEnvelope":         json.RawMessage(other.SignedDSSE(stmt)),
	})

	tests := []struct {
		name  string
		layer attLayer
		want  string
	}{
		{"cosign signature", attLayer{data: sigPayload, annotations: map[string]string{cosignSignatureAnnotation: good.Sign(sigPayload)}}, ""},
		{"cosign signature, other key", attLayer{data: sigPayload, annotations: map[string]string{cosignSignatureAnnotation: other.Sign(sigPayload)}}, "signature does not verify with the trusted keys"},
		{"cosign signature, other digest", attLayer{data: testutil.SimpleSigning("sha256:" + digestB), annotations: map[string]string{cosignSignatureAnnotation: good.Sign(testutil.SimpleSigning("sha256:" + digestB))}}, "signed payload names another image digest"},
		{"dsse attestation", attLayer{data: good.SignedDSSE(stmt)}, ""},
		{"dsse, other key", attLayer{data: other.SignedDSSE(stmt)}, "signature does not verify with the trusted keys"},
		{"dsse, unsigned envelope", attLayer{data: testutil.DSSE(stmt)}, "signature does not verify with the trusted keys"},
		{"dsse, other subject", attLayer{data: good.SignedDSSE(testutil.StatementFor("sha256:"+digestB, "https://openvex.dev/ns/v0.2.0", testutil.OpenVEXDoc))}, "attestation is about another image digest"},
		{"dsse, tampered payload", attLayer{data: testutil.Tamper(good.SignedDSSE(stmt))}, "signature does not verify with the trusted keys"},
		{"keyless bundle", attLayer{data: keylessBundle}, "keyless (Fulcio) signature; only key-based signatures are trusted"},
		{"bare statement (BuildKit)", attLayer{data: stmt}, "not signed"},
		{"plain SBOM", attLayer{data: []byte(`{"spdxVersion":"SPDX-2.3"}`)}, "not signed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := verifyLayer(keys, tt.layer, digest); got != tt.want {
				t.Errorf("verifyLayer = %q, want %q", got, tt.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// End to end through syncOrigin
// ---------------------------------------------------------------------------

func TestSyncOrigin_WrongKeyImportsNothing(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newOriginFixture(t, "hosted")
	f.publishAtOriginWith(testutil.NewSigner(t), f.digest) // signed by an untrusted key
	f.push(f.oaRepo().Tag("2026.11.0"), f.image)

	if f.w.syncOrigin(context.Background(), f.job) {
		t.Error("nothing should be imported")
	}
	if testutil.TagExists(t, f.oaRepo().Tag(strings.Replace(f.digest, ":", "-", 1)+".sig")) || f.oa.vexPuts != 0 {
		t.Error("unverified attachments were imported")
	}
	out := buf.String()
	for _, want := range []string{
		"(0 of 4 verified)",
		"[WARN]  Not importing provenance, sbom, signature, vex for your-software-repo/bitbetter/api@2026.11.0 from origin: signature does not verify with the trusted keys",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}
}

func TestSyncOrigin_SubjectMismatchImportsNothing(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newOriginFixture(t, "hosted")
	f.publishAtOriginWith(f.signer, "sha256:"+digestB) // validly signed, but about another image
	f.push(f.oaRepo().Tag("2026.11.0"), f.image)

	f.w.syncOrigin(context.Background(), f.job)
	if f.oa.vexPuts != 0 || testutil.TagExists(t, f.oaRepo().Tag(strings.Replace(f.digest, ":", "-", 1)+".att")) {
		t.Error("attachments about another digest were imported")
	}
	if out := buf.String(); !strings.Contains(out, "attestation is about another image digest") || !strings.Contains(out, "signed payload names another image digest") {
		t.Errorf("missing reasons\n%s", out)
	}
}

func TestSyncOrigin_NoTrustedKey(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newOriginFixture(t, "proxy")
	f.w.trust = &trustStore{} // nothing configured
	f.publishAtOrigin()

	f.w.syncOrigin(context.Background(), f.job)
	if f.oa.vexPuts != 0 {
		t.Error("VEX imported without a trusted key")
	}
	if !strings.Contains(buf.String(), "signed, but no trusted key is configured for this origin (OA_TRUST_KEYS)") {
		t.Errorf("missing hint\n%s", buf.String())
	}
}

func TestSyncOrigin_UnsignedSBOMNeedsOptIn(t *testing.T) {
	f := newOriginFixture(t, "hosted")
	f.push(f.originRepo().Tag("2026.11.0"), f.image)
	f.pushReferrer([]byte(`{"spdxVersion":"SPDX-2.3","packages":[]}`), "application/spdx+json")
	f.push(f.oaRepo().Tag("2026.11.0"), f.image)

	if f.w.syncOrigin(context.Background(), f.job) {
		t.Error("unsigned SBOM must not be imported by default")
	}

	f.w.originDone = sbomState{}
	f.w.cfg.ImportUnsigned = true
	if !f.w.syncOrigin(context.Background(), f.job) {
		t.Error("unsigned SBOM should be imported with OA_IMPORT_UNSIGNED=true")
	}
}

func TestSyncOrigin_VerificationDisabled(t *testing.T) {
	f := newOriginFixture(t, "hosted")
	f.w.cfg.VerifySignatures = false
	f.w.trust = nil
	f.publishAtOriginWith(testutil.NewSigner(t), f.digest) // untrusted key, but not checked
	f.push(f.oaRepo().Tag("2026.11.0"), f.image)

	if !f.w.syncOrigin(context.Background(), f.job) || f.oa.vexPuts != 2 {
		t.Errorf("with verification disabled everything is imported (vex puts %d)", f.oa.vexPuts)
	}
}

func TestVerifyAttachments_KeylessReasonKeptWithoutKeys(t *testing.T) {
	signer := testutil.NewSigner(t)
	stmt := testutil.StatementFor("sha256:"+digestA, "https://slsa.dev/provenance/v1", map[string]string{})
	bundle, _ := json.Marshal(map[string]any{
		"verificationMaterial": map[string]any{"certificate": map[string]string{"rawBytes": "MIIB"}},
		"dsseEnvelope":         json.RawMessage(signer.SignedDSSE(stmt)),
	})
	keyed := signer.SignedDSSE(stmt)

	w := newTestWorker("http://unused.invalid", func(c *Config) { c.VerifySignatures = true })
	w.trust = &trustStore{} // no keys
	atts := []attachment{
		{Kind: "attestation", layers: []attLayer{{data: bundle}}},
		{Kind: "attestation", layers: []attLayer{{data: keyed}}},
	}
	w.verifyAttachments(context.Background(), "ghcr.io/bitwarden/web", "sha256:"+digestA, atts)

	if atts[0].VerifyNote != "keyless (Fulcio) signature; only key-based signatures are trusted" {
		t.Errorf("keyless note = %q", atts[0].VerifyNote)
	}
	if atts[1].VerifyNote != "signed, but no trusted key is configured for this origin (OA_TRUST_KEYS)" {
		t.Errorf("keyed note = %q", atts[1].VerifyNote)
	}
}
