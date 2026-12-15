package testutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// HMACSignature is a webhook signature header value ("sha256=<hex>").
func HMACSignature(body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Signer signs like cosign with an ECDSA P-256 key.
type Signer struct {
	Key     *ecdsa.PrivateKey
	KeyFile string // PEM public key in a temp file
}

// NewSigner creates a key pair and writes the public key to a temp file.
func NewSigner(t *testing.T) *Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	file := filepath.Join(t.TempDir(), "cosign.pub")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &Signer{Key: k, KeyFile: file}
}

// Sign returns the base64 ASN.1 ECDSA signature over sha256(message).
func (s *Signer) Sign(message []byte) string {
	h := sha256.Sum256(message)
	sig, _ := ecdsa.SignASN1(rand.Reader, s.Key, h[:])
	return base64.StdEncoding.EncodeToString(sig)
}

// SignedDSSE returns a DSSE envelope over statement signed by s.
func (s *Signer) SignedDSSE(statement []byte) []byte {
	const pt = "application/vnd.in-toto+json"
	b, _ := json.Marshal(map[string]any{
		"payloadType": pt,
		"payload":     base64.StdEncoding.EncodeToString(statement),
		"signatures":  []map[string]string{{"sig": s.Sign(PAE(pt, statement))}},
	})
	return b
}

// PAE is the DSSE pre-authentication encoding (DSSE spec, implemented
// independently of the scanner so the tests check it against the spec).
func PAE(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload))
}

// DSSE returns a DSSE envelope over statement with a signature that does not verify.
func DSSE(statement []byte) []byte {
	b, _ := json.Marshal(map[string]any{
		"payloadType": "application/vnd.in-toto+json",
		"payload":     base64.StdEncoding.EncodeToString(statement),
		"signatures":  []map[string]string{{"sig": "MEUC"}},
	})
	return b
}

// Tamper swaps "not_affected" for "fixed" in a DSSE envelope's payload,
// keeping the signature.
func Tamper(envelope []byte) []byte {
	var e map[string]any
	_ = json.Unmarshal(envelope, &e)
	raw, _ := base64.StdEncoding.DecodeString(e["payload"].(string))
	raw = []byte(strings.Replace(string(raw), "not_affected", "fixed", 1))
	e["payload"] = base64.StdEncoding.EncodeToString(raw)
	b, _ := json.Marshal(e)
	return b
}

// Statement builds an in-toto statement without subject.
func Statement(predicateType string, predicate any) []byte {
	b, _ := json.Marshal(map[string]any{"_type": "https://in-toto.io/Statement/v1", "predicateType": predicateType, "predicate": predicate})
	return b
}

// StatementFor builds an in-toto statement about digest ("sha256:<hex>").
func StatementFor(digest, predicateType string, predicate any) []byte {
	algo, hexDigest, _ := strings.Cut(digest, ":")
	b, _ := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []map[string]any{{"name": "image", "digest": map[string]string{algo: hexDigest}}},
		"predicateType": predicateType,
		"predicate":     predicate,
	})
	return b
}

// SimpleSigning returns a cosign simple-signing payload for digest.
func SimpleSigning(digest string) []byte {
	b, _ := json.Marshal(map[string]any{"critical": map[string]any{
		"identity": map[string]string{"docker-reference": "origin/image"},
		"image":    map[string]string{"docker-manifest-digest": digest},
		"type":     "cosign container image signature",
	}})
	return b
}

// OpenVEXDoc is an OpenVEX document with two importable statements
// (CVE-2024-0001 not_affected with justification, CVE-2024-0002 fixed) and
// two that must be skipped (not_affected without justification, invalid status).
var OpenVEXDoc = map[string]any{
	"@context": "https://openvex.dev/ns/v0.2.0",
	"statements": []map[string]any{
		{"vulnerability": map[string]string{"name": "CVE-2024-0001"}, "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"},
		{"vulnerability": "CVE-2024-0002", "status": "fixed"},
		{"vulnerability": map[string]string{"name": "CVE-2024-0003"}, "status": "not_affected"},
		{"vulnerability": map[string]string{"name": "CVE-2024-0004"}, "status": "bogus"},
	},
}

// MustJSON marshals v.
func MustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
