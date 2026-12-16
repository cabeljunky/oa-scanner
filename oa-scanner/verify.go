package main

// Signature verification of origin attachments before they are imported.
//
// Trusted public keys are configured per origin with OA_TRUST_KEYS:
//
//	OA_TRUST_KEYS="dhi.io=https://example.com/dhi.pub,ghcr.io/your-software-repo=/keys/at.pub"
//
// A key applies to every origin repository that starts with its prefix ("*"
// matches all). Keys are PEM public keys (ECDSA, RSA or Ed25519), read from a
// file or an http(s) URL.
//
// Verified are:
//   - cosign image signatures (.sig tag): the signature in the layer
//     annotation over the simple-signing payload, which must name the digest;
//   - DSSE envelopes (cosign .att tag) and Sigstore bundles holding a DSSE
//     envelope (referrers): the signature over the DSSE PAE, and the in-toto
//     statement must list the image digest as a subject.
//
// Keyless (Fulcio certificate) signatures are not trusted: there is no
// transparency log or certificate identity check, so configure a key instead.

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
)

const cosignSignatureAnnotation = "dev.cosignproject.cosign/signature"

// trustKeySource is one OA_TRUST_KEYS entry.
type trustKeySource struct {
	Prefix string // origin repository prefix, "*" for all
	Source string // file path or http(s) URL
}

// parseTrustKeys parses OA_TRUST_KEYS: "prefix=source,prefix2=source2".
func parseTrustKeys(raw string) ([]trustKeySource, error) {
	var out []trustKeySource
	for _, item := range parseCSVList(raw) {
		prefix, src, ok := strings.Cut(item, "=")
		prefix, src = strings.Trim(strings.TrimSpace(prefix), "/"), strings.TrimSpace(src)
		if !ok || prefix == "" || src == "" {
			return nil, fmt.Errorf("invalid entry %q (want origin-prefix=key-file-or-url)", item)
		}
		out = append(out, trustKeySource{Prefix: prefix, Source: src})
	}
	return out, nil
}

// trustStore loads and caches the configured keys.
type trustStore struct {
	sources []trustKeySource
	client  *http.Client

	mu   sync.Mutex
	keys map[string]crypto.PublicKey // source -> key
}

// keysFor returns the trusted keys whose prefix matches the origin repository.
func (ts *trustStore) keysFor(ctx context.Context, origin string) ([]crypto.PublicKey, []error) {
	if ts == nil {
		return nil, nil
	}
	var keys []crypto.PublicKey
	var errs []error
	for _, s := range ts.sources {
		if s.Prefix != "*" && origin != s.Prefix && !strings.HasPrefix(origin, s.Prefix+"/") {
			continue
		}
		k, err := ts.load(ctx, s.Source)
		if err != nil {
			errs = append(errs, fmt.Errorf("key %s: %w", s.Source, err))
			continue
		}
		keys = append(keys, k)
	}
	return keys, errs
}

func (ts *trustStore) load(ctx context.Context, src string) (crypto.PublicKey, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if k, ok := ts.keys[src]; ok {
		return k, nil
	}
	var data []byte
	var err error
	if strings.HasPrefix(src, "https://") || strings.HasPrefix(src, "http://") {
		data, err = ts.fetch(ctx, src)
	} else {
		data, err = os.ReadFile(src)
	}
	if err != nil {
		return nil, err
	}
	k, err := parsePublicKey(data)
	if err != nil {
		return nil, err
	}
	if ts.keys == nil {
		ts.keys = map[string]crypto.PublicKey{}
	}
	ts.keys[src] = k
	return k, nil
}

func (ts *trustStore) fetch(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	client := ts.client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<10))
}

func parsePublicKey(data []byte) (crypto.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if k, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return k, nil
	}
	if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
		return cert.PublicKey, nil
	}
	return nil, fmt.Errorf("unsupported PEM block %q", block.Type)
}

// verifySignature checks sig over message with any of keys.
func verifySignature(keys []crypto.PublicKey, message, sig []byte) bool {
	for _, k := range keys {
		switch pub := k.(type) {
		case *ecdsa.PublicKey:
			var digest []byte
			switch pub.Curve {
			case elliptic.P384():
				h := sha512.Sum384(message)
				digest = h[:]
			case elliptic.P521():
				h := sha512.Sum512(message)
				digest = h[:]
			default:
				h := sha256.Sum256(message)
				digest = h[:]
			}
			if ecdsa.VerifyASN1(pub, digest, sig) {
				return true
			}
		case *rsa.PublicKey:
			h := sha256.Sum256(message)
			if rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig) == nil || rsa.VerifyPSS(pub, crypto.SHA256, h[:], sig, nil) == nil {
				return true
			}
		case ed25519.PublicKey:
			if ed25519.Verify(pub, message, sig) {
				return true
			}
		}
	}
	return false
}

// dssePAE is the DSSE pre-authentication encoding the signature covers.
func dssePAE(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload))
}

type dsseEnvelope struct {
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"`
	Signatures  []struct {
		Sig string `json:"sig"`
	} `json:"signatures"`
}

// verifyLayer verifies one attachment layer against digest. It returns ""
// when the layer is validly signed, otherwise the reason it is not.
func verifyLayer(keys []crypto.PublicKey, l attLayer, digest string) string {
	// cosign image signature: simple signing payload + annotation.
	if sig := l.annotations[cosignSignatureAnnotation]; sig != "" {
		raw, err := base64.StdEncoding.DecodeString(sig)
		if err != nil {
			return "signature annotation is not base64"
		}
		if !verifySignature(keys, l.data, raw) {
			return "signature does not verify with the trusted keys"
		}
		var payload struct {
			Critical struct {
				Image struct {
					Digest string `json:"docker-manifest-digest"`
				} `json:"image"`
			} `json:"critical"`
		}
		if json.Unmarshal(l.data, &payload) != nil || payload.Critical.Image.Digest != digest {
			return "signed payload names another image digest"
		}
		return ""
	}

	// DSSE envelope, bare or inside a Sigstore bundle.
	var probe struct {
		dsseEnvelope
		DSSEEnvelope         *dsseEnvelope `json:"dsseEnvelope"`
		VerificationMaterial *struct {
			Certificate          json.RawMessage `json:"certificate"`
			X509CertificateChain json.RawMessage `json:"x509CertificateChain"`
		} `json:"verificationMaterial"`
	}
	if err := json.Unmarshal(l.data, &probe); err != nil {
		return "not signed (unknown content)"
	}
	env := probe.dsseEnvelope
	if probe.DSSEEnvelope != nil {
		env = *probe.DSSEEnvelope
	}
	if env.Payload == "" || len(env.Signatures) == 0 {
		return "not signed"
	}
	if vm := probe.VerificationMaterial; vm != nil && (len(vm.Certificate) > 0 || len(vm.X509CertificateChain) > 0) && len(keys) == 0 {
		return "keyless (Fulcio) signature; only key-based signatures are trusted"
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return "DSSE payload is not base64"
	}
	pae := dssePAE(env.PayloadType, payload)
	ok := false
	for _, s := range env.Signatures {
		raw, err := base64.StdEncoding.DecodeString(s.Sig)
		if err == nil && verifySignature(keys, pae, raw) {
			ok = true
			break
		}
	}
	if !ok {
		if vm := probe.VerificationMaterial; vm != nil && (len(vm.Certificate) > 0 || len(vm.X509CertificateChain) > 0) {
			return "keyless (Fulcio) signature; only key-based signatures are trusted"
		}
		return "signature does not verify with the trusted keys"
	}
	var st struct {
		Subject []struct {
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	if json.Unmarshal(payload, &st) != nil {
		return "signed payload is not an in-toto statement"
	}
	algo, hex, _ := strings.Cut(digest, ":")
	for _, s := range st.Subject {
		if strings.EqualFold(s.Digest[algo], hex) {
			return ""
		}
	}
	return "attestation is about another image digest"
}

// verifyAttachments marks each attachment verified or records why not.
// With verification disabled every attachment counts as verified.
func (w *ScannerWorker) verifyAttachments(ctx context.Context, origin, digest string, atts []attachment) {
	if !w.cfg.VerifySignatures {
		for i := range atts {
			atts[i].Verified = true
			atts[i].VerifyNote = "verification disabled"
		}
		return
	}
	keys, errs := w.trust.keysFor(ctx, origin)
	for _, err := range errs {
		logWarn("Trusted key for origin %s could not be loaded: %v", origin, err)
	}
	for i := range atts {
		a := &atts[i]
		reason := ""
		if len(a.layers) == 0 {
			reason = "not signed"
		}
		for _, l := range a.layers {
			if r := verifyLayer(keys, l, digest); r != "" {
				reason = r
				break
			}
		}
		unsigned := strings.HasPrefix(reason, "not signed")
		switch {
		case reason == "":
			a.Verified = true
			a.VerifyNote = "signature verified"
		case unsigned && w.cfg.ImportUnsigned:
			a.Verified = true
			a.VerifyNote = "unsigned; imported because OA_IMPORT_UNSIGNED=true"
		case !unsigned && len(keys) == 0 && !strings.HasPrefix(reason, "keyless"):
			a.VerifyNote = "signed, but no trusted key is configured for this origin (OA_TRUST_KEYS)"
		default:
			a.VerifyNote = reason
		}
	}
}
