package main

// OCI referrers: SBOMs and attestations pushed next to an image with a
// `subject` that points at the image manifest. OpenArtifact indexes referrers
// of images in hosted docker repositories: an SBOM referrer becomes an SBOM
// report of the subject digest (used by scans), an in-toto attestation in a
// DSSE envelope shows up in the image's attestations. Unlike a cosign tag
// (sha256-<hex>.sbom), a referrer adds no tag to the image.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const (
	spdxJSONMediaType   = "application/spdx+json"
	dsseMediaType       = "application/vnd.dsse.envelope.v1+json"
	inTotoPayloadType   = "application/vnd.in-toto+json"
	ociEmptyMediaType   = "application/vnd.oci.empty.v1+json"
	referrerSourceAnnot = "dev.oa-scanner.source"
)

// ownPushes remembers the manifests this process pushed (referrers), so the
// upload webhooks they cause are recognised and not processed as new images.
var ownPushes = &pushRecord{}

// ownPushTTL is how long a pushed digest is remembered; webhooks arrive within
// seconds.
const ownPushTTL = 10 * time.Minute

type pushRecord struct {
	mu sync.Mutex
	at map[string]time.Time
}

func (p *pushRecord) add(digest string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.at == nil {
		p.at = map[string]time.Time{}
	}
	for d, t := range p.at {
		if now.Sub(t) > ownPushTTL {
			delete(p.at, d)
		}
	}
	p.at[digest] = now
}

// has reports whether digest was pushed by this process within ownPushTTL.
func (p *pushRecord) has(digest string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	t, ok := p.at[digest]
	return ok && time.Since(t) <= ownPushTTL
}

// rawManifest lets remote.Put push a manifest we built ourselves.
type rawManifest struct {
	body []byte
	mt   types.MediaType
}

func (r rawManifest) RawManifest() ([]byte, error)        { return r.body, nil }
func (r rawManifest) MediaType() (types.MediaType, error) { return r.mt, nil }

// referrerBlob is the one layer of a referrer manifest.
type referrerBlob struct {
	data        []byte
	mediaType   string
	annotations map[string]string
}

// pushReferrer pushes an OCI 1.1 artifact manifest holding blob with subject
// set to the image subjectDigest in repo. The manifest is built
// deterministically (no timestamps), so pushing the same content twice gives
// the same digest: an existing referrer is detected and not pushed again.
// It returns the referrer digest and whether it was newly pushed.
func pushReferrer(repo name.Repository, subjectDigest, artifactType string, blob referrerBlob, annotations map[string]string, opts []remote.Option) (string, bool, error) {
	subjectDesc, err := remote.Head(repo.Digest(subjectDigest), opts...)
	if err != nil {
		return "", false, fmt.Errorf("subject %s: %w", subjectDigest, err)
	}
	return pushReferrerOf(repo, *subjectDesc, artifactType, blob, annotations, opts)
}

// pushReferrerOf is pushReferrer for a subject that repo need not hold.
func pushReferrerOf(repo name.Repository, subjectDesc v1.Descriptor, artifactType string, blob referrerBlob, annotations map[string]string, opts []remote.Option) (string, bool, error) {
	config := static.NewLayer([]byte("{}"), ociEmptyMediaType)
	layer := static.NewLayer(blob.data, types.MediaType(blob.mediaType))
	configDesc, err := blobDescriptor(config, ociEmptyMediaType, nil)
	if err != nil {
		return "", false, err
	}
	layerDesc, err := blobDescriptor(layer, blob.mediaType, blob.annotations)
	if err != nil {
		return "", false, err
	}

	m := v1.Manifest{
		SchemaVersion: 2,
		MediaType:     types.OCIManifestSchema1,
		ArtifactType:  artifactType,
		Config:        configDesc,
		Layers:        []v1.Descriptor{layerDesc},
		Annotations:   annotations,
		Subject: &v1.Descriptor{
			MediaType: subjectDesc.MediaType,
			Digest:    subjectDesc.Digest,
			Size:      subjectDesc.Size,
		},
	}
	body, err := json.Marshal(m)
	if err != nil {
		return "", false, err
	}
	digest, _, err := v1.SHA256(bytes.NewReader(body))
	if err != nil {
		return "", false, err
	}
	ref := repo.Digest(digest.String())
	if _, err := remote.Head(ref, opts...); err == nil {
		return digest.String(), false, nil // already there
	}

	// Record the digest before the manifest exists: OpenArtifact can send the
	// upload webhook before remote.Put returns.
	ownPushes.add(digest.String())
	for _, l := range []v1.Layer{config, layer} {
		if err := remote.WriteLayer(repo, l, opts...); err != nil {
			return "", false, fmt.Errorf("upload blob: %w", err)
		}
	}
	if err := remote.Put(ref, rawManifest{body: body, mt: types.OCIManifestSchema1}, opts...); err != nil {
		return "", false, fmt.Errorf("push referrer manifest: %w", err)
	}
	return digest.String(), true, nil
}

func blobDescriptor(l v1.Layer, mediaType string, annotations map[string]string) (v1.Descriptor, error) {
	d, err := l.Digest()
	if err != nil {
		return v1.Descriptor{}, err
	}
	size, err := l.Size()
	if err != nil {
		return v1.Descriptor{}, err
	}
	return v1.Descriptor{MediaType: types.MediaType(mediaType), Digest: d, Size: size, Annotations: annotations}, nil
}

// pushSBOMReferrer attaches an SBOM document (CycloneDX or SPDX JSON) to the
// image subjectDigest as an OCI referrer, which OpenArtifact ingests as the
// image's SBOM.
func pushSBOMReferrer(repo name.Repository, subjectDigest string, doc []byte, source string, opts []remote.Option) (string, bool, error) {
	mt := sbomMediaType(doc)
	return pushReferrer(repo, subjectDigest, mt,
		referrerBlob{data: doc, mediaType: mt},
		map[string]string{referrerSourceAnnot: source}, opts)
}

// pushSBOMReferrerOf is pushSBOMReferrer for an image that repo need not hold.
func pushSBOMReferrerOf(repo name.Repository, subject v1.Descriptor, doc []byte, source string, opts []remote.Option) (string, bool, error) {
	mt := sbomMediaType(doc)
	return pushReferrerOf(repo, subject, mt,
		referrerBlob{data: doc, mediaType: mt},
		map[string]string{referrerSourceAnnot: source}, opts)
}

// pushAttestationReferrer attaches an in-toto statement to the image
// subjectDigest as an OCI referrer holding a DSSE envelope. The envelope
// carries no signature (BuildKit does not sign its attestations), so
// OpenArtifact lists it as not verified.
func pushAttestationReferrer(repo name.Repository, subjectDigest, predicateType string, statement []byte, source string, opts []remote.Option) (string, bool, error) {
	env, err := json.Marshal(map[string]any{
		"payloadType": inTotoPayloadType,
		"payload":     base64.StdEncoding.EncodeToString(statement),
		"signatures":  []any{},
	})
	if err != nil {
		return "", false, err
	}
	return pushReferrer(repo, subjectDigest, dsseMediaType,
		referrerBlob{data: env, mediaType: dsseMediaType, annotations: map[string]string{"in-toto.io/predicate-type": predicateType}},
		map[string]string{referrerSourceAnnot: source, "in-toto.io/predicate-type": predicateType}, opts)
}

// sbomMediaType tells a CycloneDX JSON document from an SPDX JSON one.
func sbomMediaType(doc []byte) string {
	var probe struct {
		BOMFormat   string `json:"bomFormat"`
		SPDXVersion string `json:"spdxVersion"`
	}
	_ = json.Unmarshal(doc, &probe)
	if probe.SPDXVersion != "" || (probe.BOMFormat == "" && bytes.Contains(doc, []byte(`"spdx`))) {
		return spdxJSONMediaType
	}
	return cycloneDXMediaType
}

// mergeSBOMs returns one SBOM for an image index from the SBOMs of its
// platforms: the document itself when there is one, otherwise a CycloneDX
// document with the union of their components (by package URL).
func mergeSBOMs(docs [][]byte) []byte {
	switch len(docs) {
	case 0:
		return nil
	case 1:
		return docs[0]
	}
	byPURL := map[string]sbomComponent{}
	for _, d := range docs {
		for _, c := range componentsFromSBOM(d) {
			byPURL[c.PURL] = c
		}
	}
	purls := make([]string, 0, len(byPURL))
	for p := range byPURL {
		purls = append(purls, p)
	}
	sort.Strings(purls)
	type cdxComponent struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version,omitempty"`
		PURL    string `json:"purl"`
	}
	comps := make([]cdxComponent, 0, len(purls))
	for _, p := range purls {
		c := byPURL[p]
		comps = append(comps, cdxComponent{Type: "library", Name: c.Name, Version: c.Version, PURL: p})
	}
	out, _ := json.Marshal(map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"version":     1,
		"components":  comps,
	})
	return out
}
