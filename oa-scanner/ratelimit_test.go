package main

import (
	"context"
	"net/http/httptest"
	"oa-scanner/internal/testutil"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// rateLimitFixture: proxy repository "docker-io" whose upstream is the
// counting registry; OpenArtifact's registry (mirror) holds the same images.
func rateLimitFixture(t *testing.T) (*ScannerWorker, *testutil.CountingRegistry, *fakeOA, string) {
	t.Helper()
	origin := testutil.NewCountingRegistry(t)
	mirror := httptest.NewServer(registry.New())
	t.Cleanup(mirror.Close)
	mirrorHost := strings.TrimPrefix(mirror.URL, "http://")

	idx := testutil.MultiPlatformIndex(t)
	for _, ref := range []string{origin.Host + "/library/traefik:3", mirrorHost + "/docker-io/library/traefik:3"} {
		tag, _ := name.NewTag(ref, name.Insecure)
		if err := remote.WriteIndex(tag, idx); err != nil {
			t.Fatal(err)
		}
	}
	d, _ := idx.Digest()

	oa := newFakeOA(t)
	oa.repoTypes = map[string]string{"docker-io": "proxy"}
	oa.repoUpstream = map[string]string{"docker-io": origin.URL}
	w := newTestWorker(oa.srv.URL, func(c *Config) {
		c.OriginSync = true
		c.VerifySignatures = true
		c.Registry = mirrorHost
		c.RegistryInsecure = true
		c.OriginBackoff = time.Hour
	})
	return w, origin, oa, d.String()
}

func TestOrigin_NoCountedPullsWhenNothingExists(t *testing.T) {
	w, origin, _, digest := rateLimitFixture(t)
	origin.ManifestGET.Store(0)

	w.triggerScan(context.Background(), ScanJob{Repo: "docker-io", Name: "library/traefik", Version: "3", Ecosystem: "docker", ArtifactID: digest})

	if got := origin.ManifestGET.Load(); got != 0 {
		t.Errorf("manifest GETs at the origin = %d, want 0 (HEAD checks, index read from OpenArtifact)", got)
	}
	if origin.ManifestHEAD.Load() == 0 {
		t.Error("expected HEAD requests at the origin")
	}
}

func TestOrigin_RateLimitPausesRegistry(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, origin, oa, digest := rateLimitFixture(t)
	origin.Limited.Store(true)
	job := ScanJob{Repo: "docker-io", Name: "library/traefik", Version: "3", Ecosystem: "docker", ArtifactID: digest}

	w.triggerScan(context.Background(), job)

	out := buf.String()
	if n := strings.Count(out, "[WARN]  Rate limit reached at "+origin.Host); n != 1 {
		t.Errorf("want exactly one rate-limit warning, got %d\n%s", n, out)
	}
	for _, want := range []string{"origin checks for this registry are paused until", "No credentials are configured for " + origin.Host} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "Origin check failed") {
		t.Errorf("rate limits must not be reported per image\n%s", out)
	}
	if len(oa.bodies) == 0 {
		t.Error("the scan itself must still be requested")
	}

	// While paused: no requests at all to the origin, for any image.
	before := origin.Requests.Load()
	w.scanned.reset()
	w.triggerScan(context.Background(), job)
	if got := origin.Requests.Load() - before; got != 0 {
		t.Errorf("requests to a paused origin = %d, want 0", got)
	}

	// Pause over: checked again (the claim was released) and resumed.
	origin.Limited.Store(false)
	w.originPause.Store(origin.Host, time.Now().Add(-time.Second))
	w.scanned.reset()
	before = origin.Requests.Load()
	w.triggerScan(context.Background(), job)
	if origin.Requests.Load() == before {
		t.Error("origin should be checked again after the pause")
	}
	if !strings.Contains(buf.String(), "[INFO]  Resuming origin checks at "+origin.Host) {
		t.Errorf("missing resume message\n%s", buf.String())
	}
}

func TestReportUnverified_UnsignedIsDebugAndLabelsCounted(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w := newTestWorker("http://unused.invalid")
	var atts []attachment
	for range 6 {
		atts = append(atts, attachment{Kind: "attestation", PredicateType: "https://slsa.dev/provenance/v1", VerifyNote: "not signed"})
	}
	atts = append(atts,
		attachment{Kind: "attestation", PredicateType: "https://slsa.dev/provenance/v1", VerifyNote: "signature does not verify with the trusted keys"},
		attachment{Kind: "attestation", PredicateType: "https://slsa.dev/provenance/v1", VerifyNote: "signature does not verify with the trusted keys"},
		attachment{Kind: "signature", VerifyNote: "signature does not verify with the trusted keys"},
	)
	w.reportUnverified(npmJob, atts)

	out := buf.String()
	if strings.Contains(out, "not signed") {
		t.Errorf("unsigned items must not be logged without debug\n%s", out)
	}
	if !strings.Contains(out, "[WARN]  Not importing 2 provenance, signature for npm/lodash@4 from origin: signature does not verify with the trusted keys") {
		t.Errorf("unexpected warning\n%s", out)
	}
}

// tokenRegistry: an in-memory registry behind an anonymous Docker token flow
// (like ghcr.io for public images) that counts token requests.
func TestDiscoverAttachments_FetchesRegistryTokenOnce(t *testing.T) {
	reg := testutil.NewTokenRegistry(t)
	idx := testutil.MultiPlatformIndex(t)
	tag, _ := name.NewTag(reg.Host+"/bitwarden/web:1", name.Insecure)
	if err := remote.WriteIndex(tag, idx); err != nil {
		t.Fatal(err)
	}
	d, _ := idx.Digest()
	reg.Tokens.Store(0)

	w := newTestWorker("http://unused.invalid")
	if _, err := w.discoverAttachments(context.Background(), reg.Host+"/bitwarden/web", d.String(), ""); err != nil {
		t.Fatal(err)
	}
	if got := reg.Tokens.Load(); got != 1 {
		t.Errorf("token requests for one origin check = %d, want 1", got)
	}
}
