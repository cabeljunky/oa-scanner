package testutil

import (
	"archive/tar"
	"bytes"
	"io"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// PushNPMImage pushes a one-layer image holding an npm package (left-pad
// 1.3.0) to <host>/your-software-repo/your-software-repo/bitbetter/api:2026.11.0 and
// returns the repository and the manifest digest.
func PushNPMImage(t *testing.T, host string, opts ...remote.Option) (string, string) {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	files := map[string]string{
		"app/node_modules/left-pad/package.json": `{"name":"left-pad","version":"1.3.0","license":"WTFPL"}`,
		"app/package.json":                       `{"name":"app","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}`,
	}
	for n, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	// The opener is called once per read of the layer (digest, upload), so it
	// hands out a new reader over the same bytes each time.
	data := buf.Bytes()
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	repo := host + "/your-software-repo/your-software-repo/bitbetter/api"
	ref, _ := name.NewTag(repo+":2026.11.0", name.Insecure)
	if err := remote.Write(ref, img, opts...); err != nil {
		t.Fatal(err)
	}
	d, _ := img.Digest()
	return repo, d.String()
}

// RandomImage returns a small random image.
func RandomImage(t *testing.T) v1.Image {
	t.Helper()
	img, err := random.Image(128, 1)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// MultiPlatformIndex builds a two-platform index (linux/amd64, linux/arm64).
func MultiPlatformIndex(t *testing.T) v1.ImageIndex {
	t.Helper()
	return mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: RandomImage(t), Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: RandomImage(t), Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
}

// LayerImage returns an OCI image with one layer holding content.
func LayerImage(t *testing.T, content []byte, mediaType string) v1.Image {
	t.Helper()
	img, err := mutate.Append(empty.Image, mutate.Addendum{Layer: static.NewLayer(content, types.MediaType(mediaType)), MediaType: types.MediaType(mediaType)})
	if err != nil {
		t.Fatal(err)
	}
	return mutate.ConfigMediaType(mutate.MediaType(img, types.OCIManifestSchema1), types.OCIConfigJSON)
}

// TagExists reports whether ref exists (HEAD succeeds).
func TagExists(t *testing.T, ref name.Reference, opts ...remote.Option) bool {
	t.Helper()
	_, err := remote.Head(ref, opts...)
	return err == nil
}
