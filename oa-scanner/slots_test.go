package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"oa-scanner/internal/testutil"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// busyOA answers scan requests with 429 too_many_scans `busy` times, then 200.
func busyOA(t *testing.T, busy int32) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/vuln/scan") {
			http.NotFound(rw, r)
			return
		}
		if calls.Add(1) <= busy {
			rw.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(rw, `{"error":"all scan slots are busy; retry later","code":"too_many_scans"}`)
			return
		}
		writeJSON(rw, http.StatusOK, map[string]string{"id": "scan-1", "scan_status": "scanning"})
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestScanSlot_WaitsForFreeSlot(t *testing.T) {
	buf := testutil.CaptureLog(t)
	srv, calls := busyOA(t, 12) // more than RetryMax: the old code gave up here
	w := newTestWorker(srv.URL)

	w.triggerScan(context.Background(), npmJob)

	if calls.Load() != 13 {
		t.Errorf("scan requests = %d, want 13", calls.Load())
	}
	out := buf.String()
	if strings.Count(out, "[INFO]  OpenArtifact has no free scan slot for npm/lodash@4 (HTTP 429); waiting for one, up to 1s") != 1 {
		t.Errorf("want exactly one waiting message\n%s", out)
	}
	if !strings.Contains(out, "[INFO]  Scan started for npm/lodash@4") {
		t.Errorf("scan should start once a slot is free\n%s", out)
	}
	if strings.Contains(out, "[WARN]") || strings.Contains(out, "[ERROR]") {
		t.Errorf("a busy server is not a warning\n%s", out)
	}
}

func TestScanSlot_GivesUpAfterWait(t *testing.T) {
	buf := testutil.CaptureLog(t)
	srv, _ := busyOA(t, 1<<30)
	w := newTestWorker(srv.URL, func(c *Config) {
		c.ScanSlotWait = 30 * time.Millisecond
		c.ScanSlotPoll = 5 * time.Millisecond
	})

	w.triggerScan(context.Background(), npmJob)

	out := buf.String()
	if !strings.Contains(out, "[ERROR] Scan of npm/lodash@4 not started: OpenArtifact had no free scan slot within 30ms (HTTP 429: {\"error\":\"all scan slots are busy; retry later\",\"code\":\"too_many_scans\"})") {
		t.Errorf("missing final error with response body\n%s", out)
	}
}

func TestRetryAfter(t *testing.T) {
	tests := []struct {
		header string
		want   time.Duration
	}{
		{"", 0},
		{"7", 7 * time.Second},
		{"-1", 0},
		{"86400", 5 * time.Minute}, // capped
		{"soon", 0},
	}
	for _, tt := range tests {
		resp := &http.Response{Header: http.Header{}}
		if tt.header != "" {
			resp.Header.Set("Retry-After", tt.header)
		}
		if got := retryAfter(resp); got != tt.want {
			t.Errorf("Retry-After %q = %s, want %s", tt.header, got, tt.want)
		}
	}
	resp := &http.Response{Header: http.Header{"Retry-After": {time.Now().Add(30 * time.Second).UTC().Format(http.TimeFormat)}}}
	if got := retryAfter(resp); got < 25*time.Second || got > 31*time.Second {
		t.Errorf("HTTP-date Retry-After = %s, want ~30s", got)
	}
}

func TestDoWithRetry_LastResponseBodyReadable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		http.Error(rw, "upstream down", http.StatusBadGateway)
	}))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := newTestWorker(srv.URL).doWithRetry(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || !strings.Contains(string(body), "upstream down") {
		t.Errorf("body = %q, %v; want the last response's body", body, err)
	}
}

func TestLocateImage_DisplayNameWithoutRepeatedRepository(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, _, _, digest := locateFixture(t, "your-software-repo/ejbca")

	w.triggerScan(context.Background(), ScanJob{Repo: "your-software-repo", Name: "your-software-repo/ejbca", Version: "latest", Ecosystem: "docker", ArtifactID: digest})

	out := buf.String()
	if !strings.Contains(out, "Scan started for your-software-repo/ejbca@latest") || strings.Contains(out, "your-software-repo/your-software-repo/ejbca") {
		t.Errorf("display name should be your-software-repo/ejbca@latest\n%s", out)
	}
}

func TestProxy_NoRegistryLookupsWithoutOriginSync(t *testing.T) {
	var registryCalls atomic.Int32
	inner := registry.New()
	reg := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		registryCalls.Add(1)
		inner.ServeHTTP(rw, r)
	}))
	defer reg.Close()
	host := strings.TrimPrefix(reg.URL, "http://")

	idx := testutil.MultiPlatformIndex(t)
	ref, _ := name.NewTag(host+"/docker-io/valkey/valkey:8", name.Insecure)
	if err := remote.WriteIndex(ref, idx); err != nil {
		t.Fatal(err)
	}
	d, _ := idx.Digest()
	before := registryCalls.Load()

	oa := newFakeOA(t)
	oa.repoTypes = map[string]string{"docker-io": "proxy"}
	w := newTestWorker(oa.srv.URL, func(c *Config) { c.Registry = host; c.RegistryInsecure = true })
	job := ScanJob{Repo: "docker-io", Name: "valkey/valkey", Version: "8", Ecosystem: "docker", ArtifactID: d.String()}

	w.triggerScan(context.Background(), job)
	if got := registryCalls.Load() - before; got != 0 {
		t.Errorf("registry calls for a proxy image without origin sync = %d, want 0", got)
	}
	if len(oa.bodies) != 1 || oa.bodies[0]["artifact_id"] != d.String() {
		t.Errorf("want one scan of the tag's digest, got %v", oa.bodies)
	}

	// With origin sync the platforms are inspected (VEX is per platform).
	w.cfg.OriginSync = true
	w.scanned.reset()
	w.triggerScan(context.Background(), job)
	if registryCalls.Load()-before == 0 {
		t.Error("with origin sync the proxy image should be inspected")
	}
}
