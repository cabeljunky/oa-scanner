package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"oa-scanner/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

func TestVerifyHMAC(t *testing.T) {
	body := []byte(`{"event":"x"}`)
	good := testutil.HMACSignature(body, "s3cret")

	tests := []struct {
		name, header string
		want         bool
	}{
		{"with prefix", good, true},
		{"without prefix", strings.TrimPrefix(good, "sha256="), true},
		{"wrong secret", testutil.HMACSignature(body, "other"), false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := verifyHMAC(body, tt.header, "s3cret"); got != tt.want {
				t.Errorf("verifyHMAC() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseCSVSet(t *testing.T) {
	got := parseCSVSet(" a, b ,,c ")
	if len(got) != 3 || !got["a"] || !got["b"] || !got["c"] {
		t.Errorf("parseCSVSet() = %v", got)
	}
	if len(parseCSVSet("")) != 0 {
		t.Error("expected empty set for empty input")
	}
}

func TestEnvHelpers(t *testing.T) {
	t.Setenv("T_STR", "val")
	t.Setenv("T_BOOL", "false")
	t.Setenv("T_BAD_BOOL", "nope")
	t.Setenv("T_INT", "7")
	t.Setenv("T_NEG_INT", "-1")
	t.Setenv("T_DUR", "250ms")
	t.Setenv("T_BAD_DUR", "-5s")

	if got := getEnv("T_STR", "x"); got != "val" {
		t.Errorf("getEnv = %q", got)
	}
	if got := getEnv("T_MISSING", "fb"); got != "fb" {
		t.Errorf("getEnv fallback = %q", got)
	}
	if getBoolEnv("T_BOOL", true) {
		t.Error("getBoolEnv should parse false")
	}
	if !getBoolEnv("T_BAD_BOOL", true) {
		t.Error("getBoolEnv should fall back on invalid input")
	}
	if got := getIntEnv("T_INT", 1); got != 7 {
		t.Errorf("getIntEnv = %d", got)
	}
	if got := getIntEnv("T_NEG_INT", 1); got != 1 {
		t.Errorf("getIntEnv should reject negatives, got %d", got)
	}
	if got := parseDurationEnv("T_DUR", time.Second); got != 250*time.Millisecond {
		t.Errorf("parseDurationEnv = %s", got)
	}
	if got := parseDurationEnv("T_BAD_DUR", time.Second); got != time.Second {
		t.Errorf("parseDurationEnv should reject non-positive, got %s", got)
	}
}

func TestGetSecret(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(file, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("T_SECRET", "from-env")
	if got := getSecret("T_SECRET"); got != "from-env" {
		t.Errorf("getSecret env = %q", got)
	}

	t.Setenv("T_SECRET_FILE", file)
	if got := getSecret("T_SECRET"); got != "from-file" {
		t.Errorf("getSecret should prefer _FILE, got %q", got)
	}
}

// ---------------------------------------------------------------------------
// OpenArtifact API interaction
// ---------------------------------------------------------------------------

func TestListRepositories_ResponseShapes(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"wrapped repositories", `{"repositories":[{"name":"a"},{"name":"b"}],"total":2}`},
		{"wrapped items", `{"items":[{"name":"a"},{"name":"b"}],"total":2}`},
		{"bare array", `[{"name":"a"},{"name":"b"}]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(rw, tt.body)
			}))
			defer srv.Close()

			repos, err := newTestWorker(srv.URL).listRepositories(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(repos) != 2 || repos[0].Name != "a" || repos[1].Name != "b" {
				t.Errorf("got %+v", repos)
			}
		})
	}
}

func TestListRepositories_Paginates(t *testing.T) {
	var pages []string
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		pages = append(pages, page)
		n := 100
		if page == "2" {
			n = 5
		}
		repos := make([]Repository, n)
		for i := range repos {
			repos[i] = Repository{Name: fmt.Sprintf("r%s-%d", page, i)}
		}
		writeJSON(rw, http.StatusOK, map[string]any{"repositories": repos, "total": 105})
	}))
	defer srv.Close()

	repos, err := newTestWorker(srv.URL).listRepositories(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(repos) != 105 {
		t.Errorf("got %d repos, want 105", len(repos))
	}
	if strings.Join(pages, ",") != "1,2" {
		t.Errorf("requested pages %v, want [1 2]", pages)
	}
}

func TestListRepositories_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		http.Error(rw, "nope", http.StatusForbidden)
	}))
	defer srv.Close()

	if _, err := newTestWorker(srv.URL).listRepositories(context.Background()); err == nil {
		t.Fatal("expected error on HTTP 403")
	}
}

func TestEnqueueRepo_PaginatesAndEscapes(t *testing.T) {
	oa := newFakeOA(t)
	for i := range 150 {
		oa.packages["my repo"] = append(oa.packages["my repo"], map[string]string{"name": fmt.Sprintf("p%d", i), "version": "1"})
	}
	oa.packages["my repo"] = append(oa.packages["my repo"], map[string]string{"name": "", "version": "1"}) // skipped

	w := newTestWorker(oa.srv.URL, func(c *Config) {})
	w.queue = make(chan ScanJob, 200)
	w.enqueueRepo(context.Background(), "my repo")

	jobs := drain(w.queue)
	if len(jobs) != 150 {
		t.Fatalf("queued %d jobs, want 150", len(jobs))
	}
	if jobs[0].Repo != "my repo" {
		t.Errorf("repo = %q", jobs[0].Repo)
	}
	for _, a := range oa.authSeen {
		if a != "Bearer test-token" {
			t.Errorf("Authorization header = %q", a)
		}
	}
}

func TestRunFullScan_SkipsGroupsAndExcluded(t *testing.T) {
	oa := newFakeOA(t)
	oa.repos = []Repository{
		{Name: "local", RepoType: "local"},
		{Name: "group", RepoType: "Group"},
		{Name: "excluded", RepoType: "local"},
	}
	for _, r := range []string{"local", "group", "excluded"} {
		oa.packages[r] = []map[string]string{{"name": "pkg-" + r, "version": "1"}}
	}

	w := newTestWorker(oa.srv.URL, func(c *Config) { c.ExcludeRepos = map[string]bool{"excluded": true} })
	if !w.runFullScan(context.Background()) {
		t.Fatal("runFullScan returned false")
	}

	jobs := drain(w.queue)
	if len(jobs) != 1 || jobs[0].Repo != "local" || jobs[0].Name != "pkg-local" {
		t.Errorf("jobs = %+v", jobs)
	}
	if w.sweeping.Load() {
		t.Error("sweeping flag not reset")
	}
}

func TestRunFullScan_SingleRepoMode(t *testing.T) {
	oa := newFakeOA(t)
	oa.packages["only"] = []map[string]string{{"name": "x", "version": "1"}}

	w := newTestWorker(oa.srv.URL, func(c *Config) { c.ScanAllRepos = false; c.TargetRepo = "only" })
	w.runFullScan(context.Background())

	jobs := drain(w.queue)
	if len(jobs) != 1 || jobs[0].Repo != "only" {
		t.Errorf("jobs = %+v", jobs)
	}
}

func TestRunFullScan_RefusesConcurrentSweep(t *testing.T) {
	w := newTestWorker("http://unused.invalid")
	w.sweeping.Store(true)
	if w.runFullScan(context.Background()) {
		t.Error("runFullScan should refuse while another sweep is running")
	}
	if !w.sweeping.Load() {
		t.Error("runFullScan must not clear a flag it did not set")
	}
}

func TestTriggerScan_PostsPayload(t *testing.T) {
	oa := newFakeOA(t)
	w := newTestWorker(oa.srv.URL)
	w.triggerScan(context.Background(), ScanJob{Repo: "my repo", Name: "lib", Version: "2.0", Ecosystem: "npm", ArtifactID: "row-1"})

	if len(oa.scans) != 1 || oa.scans[0] != "my repo/lib@2.0" {
		t.Fatalf("scans = %v", oa.scans)
	}
	want := map[string]any{"artifact_id": "row-1", "ecosystem": "npm", "package_name": "lib", "package_version": "2.0"}
	if fmt.Sprint(oa.bodies[0]) != fmt.Sprint(want) {
		t.Errorf("body = %v, want %v", oa.bodies[0], want)
	}
}

func TestDoWithRetry(t *testing.T) {
	t.Run("retries transient errors and resends body", func(t *testing.T) {
		var calls int
		var bodies []string
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			calls++
			b, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(b))
			switch calls {
			case 1:
				rw.WriteHeader(http.StatusInternalServerError)
			case 2:
				rw.WriteHeader(http.StatusTooManyRequests)
			default:
				rw.WriteHeader(http.StatusOK)
			}
		}))
		defer srv.Close()

		w := newTestWorker(srv.URL)
		req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader("payload"))
		resp, err := w.doWithRetry(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || calls != 3 {
			t.Errorf("status=%d calls=%d", resp.StatusCode, calls)
		}
		for i, b := range bodies {
			if b != "payload" {
				t.Errorf("attempt %d body = %q", i+1, b)
			}
		}
	})

	t.Run("does not retry 4xx", func(t *testing.T) {
		var calls int
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			calls++
			rw.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
		resp, err := newTestWorker(srv.URL).doWithRetry(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if calls != 1 {
			t.Errorf("calls = %d, want 1", calls)
		}
	})

	t.Run("gives up after RetryMax", func(t *testing.T) {
		var calls int
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			calls++
			rw.WriteHeader(http.StatusBadGateway)
		}))
		defer srv.Close()

		req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
		resp, err := newTestWorker(srv.URL).doWithRetry(context.Background(), req) // RetryMax=2
		if err == nil {
			resp.Body.Close()
		}
		if calls != 3 {
			t.Errorf("calls = %d, want 3 (1 + 2 retries)", calls)
		}
	})

	t.Run("stops on context cancel", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		w := newTestWorker(srv.URL, func(c *Config) { c.RetryDelay = time.Hour })
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		go func() { time.Sleep(20 * time.Millisecond); cancel() }()
		if _, err := w.doWithRetry(ctx, req); err == nil {
			t.Error("expected context error")
		}
	})
}

// ---------------------------------------------------------------------------
// HTTP handlers
// ---------------------------------------------------------------------------

func TestHandleWebhook(t *testing.T) {
	const secret = "hook-secret"

	tests := []struct {
		name      string
		method    string
		body      string
		signed    bool
		cfg       func(*Config)
		wantCode  int
		wantQueue []ScanJob
	}{
		{name: "GET not allowed", method: http.MethodGet, wantCode: http.StatusMethodNotAllowed},
		{name: "bad signature", method: http.MethodPost, body: `{}`, signed: false, wantCode: http.StatusUnauthorized},
		{name: "invalid json", method: http.MethodPost, body: `{`, signed: true, wantCode: http.StatusBadRequest},
		{name: "ping without package", method: http.MethodPost, body: `{"event":"ping"}`, signed: true, wantCode: http.StatusAccepted},
		{
			name: "artifact event queued", method: http.MethodPost, signed: true,
			body:      `{"event":"artifact.uploaded","repository":"npm","artifact":{"name":"lodash","version":"4.17.21"}}`,
			wantCode:  http.StatusAccepted,
			wantQueue: []ScanJob{{Repo: "npm", Name: "lodash", Version: "4.17.21"}},
		},
		{
			name: "package field fallback", method: http.MethodPost, signed: true,
			body:      `{"repository":"npm","package":{"name":"react","version":"19"}}`,
			wantCode:  http.StatusAccepted,
			wantQueue: []ScanJob{{Repo: "npm", Name: "react", Version: "19"}},
		},
		{
			name: "excluded repo ignored", method: http.MethodPost, signed: true,
			body:     `{"repository":"skip","artifact":{"name":"x","version":"1"}}`,
			cfg:      func(c *Config) { c.ExcludeRepos = map[string]bool{"skip": true} },
			wantCode: http.StatusAccepted,
		},
		{
			name: "single-repo mode ignores other repo", method: http.MethodPost, signed: true,
			body:     `{"repository":"other","artifact":{"name":"x","version":"1"}}`,
			cfg:      func(c *Config) { c.ScanAllRepos = false; c.TargetRepo = "mine" },
			wantCode: http.StatusAccepted,
		},
		{
			name: "single-repo mode defaults repo", method: http.MethodPost, signed: true,
			body:      `{"artifact":{"name":"x","version":"1"}}`,
			cfg:       func(c *Config) { c.ScanAllRepos = false; c.TargetRepo = "mine" },
			wantCode:  http.StatusAccepted,
			wantQueue: []ScanJob{{Repo: "mine", Name: "x", Version: "1"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newTestWorker("http://unused.invalid", func(c *Config) {
				c.WebhookSecret = secret
				if tt.cfg != nil {
					tt.cfg(c)
				}
			})
			req := httptest.NewRequest(tt.method, "/webhook", strings.NewReader(tt.body))
			if tt.signed {
				req.Header.Set("X-OpenArtifact-Signature", testutil.HMACSignature([]byte(tt.body), secret))
			}
			rec := httptest.NewRecorder()
			w.handleWebhook(rec, req)

			if rec.Code != tt.wantCode {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantCode)
			}
			got := drain(w.queue)
			if fmt.Sprint(got) != fmt.Sprint(tt.wantQueue) {
				t.Errorf("queue = %+v, want %+v", got, tt.wantQueue)
			}
		})
	}
}

func TestHandleWebhook_QueueFullDoesNotBlock(t *testing.T) {
	w := newTestWorker("http://unused.invalid")
	w.queue = make(chan ScanJob) // unbuffered, no reader

	body := `{"repository":"npm","artifact":{"name":"x","version":"1"}}`
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		w.handleWebhook(rec, httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(body)))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("handler blocked on full queue")
	}
}

func TestHandleScanTrigger(t *testing.T) {
	newOA := func(t *testing.T) *fakeOA {
		oa := newFakeOA(t)
		oa.repos = []Repository{{Name: "a"}, {Name: "b"}}
		oa.packages["a"] = []map[string]string{{"name": "pa", "version": "1"}}
		oa.packages["b"] = []map[string]string{{"name": "pb", "version": "1"}}
		return oa
	}
	do := func(w *ScannerWorker, method, target, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		w.handleScanTrigger(context.Background())(rec, req)
		return rec
	}

	t.Run("method not allowed", func(t *testing.T) {
		w := newTestWorker("http://unused.invalid")
		if rec := do(w, http.MethodGet, "/scan", ""); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("status = %d", rec.Code)
		}
	})

	t.Run("requires token when configured", func(t *testing.T) {
		w := newTestWorker("http://unused.invalid", func(c *Config) { c.TriggerToken = "tok" })
		for _, tok := range []string{"", "wrong"} {
			if rec := do(w, http.MethodPost, "/scan", tok); rec.Code != http.StatusUnauthorized {
				t.Errorf("token %q: status = %d, want 401", tok, rec.Code)
			}
		}
	})

	t.Run("full scan queues all repos", func(t *testing.T) {
		oa := newOA(t)
		w := newTestWorker(oa.srv.URL, func(c *Config) { c.TriggerToken = "tok" })
		rec := do(w, http.MethodPost, "/scan", "tok")
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status = %d", rec.Code)
		}
		var resp map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp["scope"] != "all" {
			t.Errorf("response = %v", resp)
		}
		testutil.WaitFor(t, func() bool { return len(w.queue) == 2 && !w.sweeping.Load() })
	})

	t.Run("single repo scan", func(t *testing.T) {
		oa := newOA(t)
		w := newTestWorker(oa.srv.URL)
		rec := do(w, http.MethodPost, "/scan?repo=b", "")
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status = %d", rec.Code)
		}
		testutil.WaitFor(t, func() bool { return len(w.queue) == 1 && !w.sweeping.Load() })
		if j := <-w.queue; j.Repo != "b" || j.Name != "pb" {
			t.Errorf("job = %+v", j)
		}
	})

	t.Run("conflict while sweeping", func(t *testing.T) {
		w := newTestWorker("http://unused.invalid")
		w.sweeping.Store(true)
		for _, target := range []string{"/scan", "/scan?repo=a"} {
			if rec := do(w, http.MethodPost, target, ""); rec.Code != http.StatusConflict {
				t.Errorf("%s: status = %d, want 409", target, rec.Code)
			}
		}
	})

	t.Run("single-repo mode rejects other repo", func(t *testing.T) {
		w := newTestWorker("http://unused.invalid", func(c *Config) { c.ScanAllRepos = false; c.TargetRepo = "mine" })
		if rec := do(w, http.MethodPost, "/scan?repo=other", ""); rec.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", rec.Code)
		}
	})
}

// End-to-end: trigger -> sweep -> worker -> OpenArtifact scan API.
func TestEndToEnd_TriggerToScan(t *testing.T) {
	oa := newFakeOA(t)
	oa.repos = []Repository{{Name: "npm"}, {Name: "pypi"}}
	oa.packages["npm"] = []map[string]string{{"name": "lodash", "version": "4"}}
	oa.packages["pypi"] = []map[string]string{{"name": "requests", "version": "2"}}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	w := newTestWorker(oa.srv.URL)
	go w.runWorker(ctx)

	rec := httptest.NewRecorder()
	w.handleScanTrigger(ctx)(rec, httptest.NewRequest(http.MethodPost, "/scan", nil))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d", rec.Code)
	}

	testutil.WaitFor(t, func() bool { return oa.scanCount() == 2 })
	oa.mu.Lock()
	defer oa.mu.Unlock()
	got := strings.Join(oa.scans, ",")
	if !strings.Contains(got, "npm/lodash@4") || !strings.Contains(got, "pypi/requests@2") {
		t.Errorf("scans = %v", oa.scans)
	}
}

// Regression: concurrent POST /scan requests must result in exactly one
// accepted sweep; all others must get 409, and the repo list is fetched once.
func TestHandleScanTrigger_ConcurrentRequestsOnlyOneAccepted(t *testing.T) {
	release := make(chan struct{})
	var listCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/repositories" {
			listCalls.Add(1)
			<-release // hold the sweep open while the other requests arrive
		}
		writeJSON(rw, http.StatusOK, map[string]any{"repositories": []Repository{}})
	}))
	defer srv.Close()

	w := newTestWorker(srv.URL)
	handler := w.handleScanTrigger(context.Background())

	const n = 50
	codes := make([]int, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := httptest.NewRecorder()
			handler(rec, httptest.NewRequest(http.MethodPost, "/scan", nil))
			codes[i] = rec.Code
		}()
	}
	close(start)
	wg.Wait()

	accepted, conflicts := 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusAccepted:
			accepted++
		case http.StatusConflict:
			conflicts++
		default:
			t.Errorf("unexpected status %d", c)
		}
	}
	if accepted != 1 || conflicts != n-1 {
		t.Errorf("accepted=%d conflicts=%d, want 1 and %d", accepted, conflicts, n-1)
	}
	testutil.WaitFor(t, func() bool { return listCalls.Load() == 1 })
	time.Sleep(20 * time.Millisecond)
	if got := listCalls.Load(); got != 1 {
		t.Errorf("repository list fetched %d times, want 1", got)
	}

	// Let the held sweep finish so it does not log into later tests.
	close(release)
	testutil.WaitFor(t, func() bool { return !w.sweeping.Load() })
}

// ---------------------------------------------------------------------------
// Debug output
// ---------------------------------------------------------------------------

func TestDebugEnabled(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		debugEnv string
		levelEnv string
		want     bool
	}{
		{name: "default off"},
		{name: "-debug flag", args: []string{"-debug"}, want: true},
		{name: "--debug flag", args: []string{"--debug"}, want: true},
		{name: "OA_DEBUG=true", debugEnv: "true", want: true},
		{name: "OA_DEBUG=false", debugEnv: "false"},
		{name: "OA_LOG_LEVEL=DEBUG", levelEnv: "DEBUG", want: true},
		{name: "OA_LOG_LEVEL=info", levelEnv: "info"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("OA_DEBUG", tt.debugEnv)
			t.Setenv("OA_LOG_LEVEL", tt.levelEnv)
			if got := debugEnabled(tt.args); got != tt.want {
				t.Errorf("debugEnabled() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDebugf_OnlyWhenEnabled(t *testing.T) {
	buf := testutil.CaptureLog(t)

	newTestWorker("http://unused.invalid").debugf("hidden %d", 1)
	if buf.String() != "" {
		t.Errorf("debug disabled but got output: %q", buf.String())
	}

	newTestWorker("http://unused.invalid", func(c *Config) { c.Debug = true }).debugf("shown %d", 2)
	if got := buf.String(); got != "[DEBUG] shown 2\n" {
		t.Errorf("output = %q", got)
	}
}

func TestDebug_TracesStepsAndCallsWithoutSecrets(t *testing.T) {
	buf := testutil.CaptureLog(t)

	oa := newFakeOA(t)
	oa.repos = []Repository{{Name: "npm", RepoType: "local"}, {Name: "grp", RepoType: "group"}, {Name: "skip"}}
	oa.packages["npm"] = []map[string]string{{"name": "lodash", "version": "4"}}

	w := newTestWorker(oa.srv.URL, func(c *Config) {
		c.Debug = true
		c.APIToken = "super-secret-api-token"
		c.TriggerToken = "super-secret-trigger"
		c.WebhookSecret = "super-secret-hook"
		c.ExcludeRepos = map[string]bool{"skip": true}
	})
	w.logConfig()
	w.runFullScan(context.Background())
	w.triggerScan(context.Background(), <-w.queue)

	out := buf.String()
	for _, want := range []string{
		"config: OA_TOKEN=<set> OA_WEBHOOK_SECRET=<set> OA_TRIGGER_TOKEN=<set>",
		"sweep: start",
		"http: -> GET " + oa.srv.URL + "/api/v1/repositories?page=1&limit=100 (attempt 1/3, auth=true)",
		"http: <- GET",
		"200 OK",
		"repos: discovered 3 repositories",
		`sweep: skip "grp" (group repository)`,
		`sweep: skip "skip" (excluded by OA_EXCLUDE_REPOS)`,
		"[npm] queued npm/lodash@4 (ecosystem=npm, artifact_id=id-lodash@4",
		`scan: request body {"artifact_id":"id-lodash@4","ecosystem":"npm","package_name":"lodash","package_version":"4"}`,
		"http: -> POST " + oa.srv.URL + "/api/v1/repositories/npm/vuln/scan",
		"200 OK",
		"[INFO]  Scan started for npm/lodash@4 -> HTTP 200 (scan id scan-1, status scanning, scanners server default)",
		"sweep: finished",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("debug output missing %q", want)
		}
	}
	if strings.Contains(out, "super-secret") {
		t.Errorf("debug output leaked a secret:\n%s", out)
	}
}

func TestDebug_ReportsFailures(t *testing.T) {
	buf := testutil.CaptureLog(t)

	// Unreachable server -> connection failures are traced per attempt.
	w := newTestWorker("http://127.0.0.1:1", func(c *Config) { c.Debug = true; c.RetryMax = 1 })
	w.runFullScan(context.Background())

	// Webhook with a bad signature -> rejection reason is traced.
	w.cfg.WebhookSecret = "s"
	w.handleWebhook(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(`{}`)))

	out := buf.String()
	for _, want := range []string{
		"(attempt 1/2",
		"(attempt 2/2",
		"FAILED after",
		"Failed to list repositories",
		"webhook: signature check FAILED (header present=false)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("debug output missing %q\n--- output ---\n%s", want, out)
		}
	}
}

func TestLogLevels_PrefixAndAlignment(t *testing.T) {
	buf := testutil.CaptureLog(t)

	w := newTestWorker("http://unused.invalid", func(c *Config) { c.Debug = true })
	w.debugf("d %d", 1)
	logInfo("i %s", "x")
	logWarn("w")
	logError("e: %v", fmt.Errorf("boom"))

	want := "[DEBUG] d 1\n" +
		"[INFO]  i x\n" +
		"[WARN]  w\n" +
		"[ERROR] e: boom\n"
	if got := buf.String(); got != want {
		t.Errorf("output =\n%s\nwant\n%s", got, want)
	}
}

func TestLogLevels_UsedForOutcomes(t *testing.T) {
	buf := testutil.CaptureLog(t)

	oa := newFakeOA(t)
	oa.packages["npm"] = []map[string]string{{"name": "lodash", "version": "4"}}
	notFound := httptest.NewServer(http.NotFoundHandler())
	defer notFound.Close()

	// success -> INFO
	newTestWorker(oa.srv.URL).enqueueRepo(context.Background(), "npm")
	// HTTP 404 -> ERROR
	newTestWorker(notFound.URL).enqueueRepo(context.Background(), "missing")
	// connection failure -> WARN per retry, ERROR at the end
	newTestWorker("http://127.0.0.1:1", func(c *Config) { c.RetryMax = 1 }).runFullScan(context.Background())

	out := buf.String()
	for _, want := range []string{
		"[INFO]  [npm] Queued 1 scans",
		"[ERROR] [missing] packages endpoint returned HTTP 404",
		"[WARN]  Connection error on GET /api/v1/repositories",
		"[ERROR] Failed to list repositories",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n--- output ---\n%s", want, out)
		}
	}
	if strings.Contains(out, "[DEBUG]") {
		t.Error("debug lines printed while debug is disabled")
	}
}

// ---------------------------------------------------------------------------
// Permission denied (401/403) handling
// ---------------------------------------------------------------------------

// forbiddingOA returns 403 {"action":"manage",...} for scans in denyRepo and
// 202 for every other repository, counting scan POSTs per repository.
func forbiddingOA(t *testing.T, denyRepo string) (*httptest.Server, func(repo string) int) {
	t.Helper()
	var mu sync.Mutex
	posts := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		repo := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/repositories/"), "/vuln/scan")
		mu.Lock()
		posts[repo]++
		mu.Unlock()
		if repo == denyRepo {
			rw.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(rw, `{"action":"manage","error":"forbidden","path":""}`)
			return
		}
		rw.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)
	return srv, func(repo string) int { mu.Lock(); defer mu.Unlock(); return posts[repo] }
}

func TestTriggerScan_ForbiddenLogsOnceAndSkipsRepo(t *testing.T) {
	buf := testutil.CaptureLog(t)
	srv, posts := forbiddingOA(t, "your-software-repo")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newTestWorker(srv.URL)
	for _, j := range []ScanJob{
		{Repo: "your-software-repo", Name: "your-software-repo/bitbetter/identity", Version: "latest", Ecosystem: "docker", ArtifactID: "sha256:aa"},
		{Repo: "your-software-repo", Name: "your-software-repo/bitbetter/api", Version: "latest", Ecosystem: "docker", ArtifactID: "sha256:bb"},
		{Repo: "your-software-repo", Name: "your-software-repo/bitbetter/web", Version: "latest", Ecosystem: "docker", ArtifactID: "sha256:cc"},
		{Repo: "npm", Name: "lodash", Version: "4", Ecosystem: "npm", ArtifactID: "row-1"},
	} {
		w.queue <- j
	}
	go w.runWorker(ctx)
	testutil.WaitFor(t, func() bool { return len(w.queue) == 0 && posts("npm") == 1 })

	if got := posts("your-software-repo"); got != 1 {
		t.Errorf("POSTs to denied repo = %d, want 1 (rest should be skipped)", got)
	}
	out := buf.String()
	if n := strings.Count(out, "[ERROR] Scan denied"); n != 1 {
		t.Errorf("got %d 'Scan denied' errors, want 1\n%s", n, out)
	}
	if !strings.Contains(out, `needs the "manage" permission on repository "your-software-repo"`) {
		t.Errorf("missing permission hint\n%s", out)
	}
	if !strings.Contains(out, "[INFO]  Scan started for npm/lodash@4") {
		t.Errorf("other repositories must still be scanned\n%s", out)
	}
}

func TestTriggerScan_UnauthorizedHint(t *testing.T) {
	buf := testutil.CaptureLog(t)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		http.Error(rw, `{"error":"unauthorized"}`, http.StatusUnauthorized)
	}))
	defer srv.Close()

	newTestWorker(srv.URL).triggerScan(context.Background(), ScanJob{Repo: "r", Name: "n", Version: "1", Ecosystem: "npm", ArtifactID: "x"})
	if !strings.Contains(buf.String(), "OA_TOKEN is missing, invalid or expired") {
		t.Errorf("missing 401 hint\n%s", buf.String())
	}
}

func TestDenied_ExpiresAndResetsOnSweep(t *testing.T) {
	w := newTestWorker("http://unused.invalid")

	w.denied.Store("expired", time.Now().Add(-time.Second))
	if w.isDenied("expired") {
		t.Error("expired entry should not deny")
	}
	if _, ok := w.denied.Load("expired"); ok {
		t.Error("expired entry should be removed")
	}

	oa := newFakeOA(t)
	w = newTestWorker(oa.srv.URL)
	w.denied.Store("r", time.Now().Add(time.Hour))
	if !w.isDenied("r") {
		t.Fatal("active entry should deny")
	}
	w.runFullScan(context.Background())
	if w.isDenied("r") {
		t.Error("a new sweep should clear denied repositories")
	}
}

// ---------------------------------------------------------------------------
// Mapping package rows to OpenArtifact VulnScanRequests
// ---------------------------------------------------------------------------

func TestScanJobFor(t *testing.T) {
	tests := []struct {
		name       string
		row        PackageRow
		want       ScanJob
		wantReason string
	}{
		{
			name: "npm uses row id",
			row:  PackageRow{ID: "uuid-1", Name: "lodash", Version: "4.17.21", Format: "npm"},
			want: ScanJob{Repo: "r", Name: "lodash", Version: "4.17.21", Ecosystem: "npm", ArtifactID: "uuid-1"},
		},
		{
			name: "format is case-insensitive, falls back to name@version",
			row:  PackageRow{Name: "requests", Version: "2.0", Format: "PyPI"},
			want: ScanJob{Repo: "r", Name: "requests", Version: "2.0", Ecosystem: "pypi", ArtifactID: "requests@2.0"},
		},
		{
			name:       "docker layer blob is skipped",
			row:        PackageRow{Name: "nginx/blobs/sha256:" + digestA, Format: "docker", SHA256: digestA},
			wantReason: "docker layer blobs (the image is scanned via its manifest)",
		},
		{
			name: "docker tag row uses manifest sha256 as digest",
			row:  PackageRow{Name: "your-software-repo/bitbetter/identity", Version: "latest", Format: "docker", SHA256: strings.ToUpper(digestB)},
			want: ScanJob{Repo: "r", Name: "your-software-repo/bitbetter/identity", Version: "latest", Ecosystem: "docker", ArtifactID: "sha256:" + digestB},
		},
		{
			name: "docker manifests path with digest reference",
			row:  PackageRow{Name: "nginx/manifests/sha256:" + digestA, Format: "docker"},
			want: ScanJob{Repo: "r", Name: "nginx", Version: "sha256:" + digestA, Ecosystem: "docker", ArtifactID: "sha256:" + digestA},
		},
		{
			name:       "docker without digest is skipped",
			row:        PackageRow{Name: "nginx", Version: "1.27", Format: "docker", SHA256: "nothex"},
			wantReason: "docker rows without a manifest digest",
		},
		{
			name:       "unsupported format is skipped",
			row:        PackageRow{Name: "file.bin", Version: "1", Format: "raw"},
			wantReason: "raw packages (format not supported by the vulnerability scanners)",
		},
		{
			name:       "missing version is skipped",
			row:        PackageRow{Name: "lib", Format: "maven"},
			wantReason: "files without a package version (proxy indexes and metadata)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reason := scanJobFor("r", tt.row)
			if reason != tt.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tt.wantReason)
			}
			if got != tt.want {
				t.Errorf("job = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestEnqueueRepo_DockerAndDedupe(t *testing.T) {
	buf := testutil.CaptureLog(t)
	oa := newFakeOA(t)
	oa.packages["dhi-io"] = []map[string]string{
		{"name": "nginx/blobs/sha256:" + digestA, "version": "", "format": "docker", "sha256": digestA},
		{"name": "nginx/blobs/sha256:" + digestB, "version": "", "format": "docker", "sha256": digestB},
		{"name": "nginx", "version": "1.27", "format": "docker", "sha256": digestA},
		{"name": "nginx", "version": "latest", "format": "docker", "sha256": digestA}, // same manifest, other tag
		{"name": "lib", "version": "1.0", "format": "maven", "filename": "lib-1.0.jar"},
		{"name": "lib", "version": "1.0", "format": "maven", "filename": "lib-1.0.pom"}, // same artifact, other file
		{"name": "notes.txt", "version": "1", "format": "raw"},
	}

	w := newTestWorker(oa.srv.URL)
	w.enqueueRepo(context.Background(), "dhi-io")

	jobs := drain(w.queue)
	want := []ScanJob{
		{Repo: "dhi-io", Name: "nginx", Version: "1.27", Ecosystem: "docker", ArtifactID: "sha256:" + digestA},
		{Repo: "dhi-io", Name: "lib", Version: "1.0", Ecosystem: "maven", ArtifactID: "id-lib@1.0"},
	}
	if fmt.Sprint(jobs) != fmt.Sprint(want) {
		t.Errorf("jobs =\n%+v\nwant\n%+v", jobs, want)
	}
	if out := buf.String(); !strings.Contains(out, "[INFO]  [dhi-io] Queued 2 scans, skipped 1 raw packages (format not supported by the vulnerability scanners); 2 docker layer blobs") {
		t.Errorf("summary line missing\n%s", out)
	}
}

func TestListPackages_UsesHasMore(t *testing.T) {
	var pages []string
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		pages = append(pages, page)
		// Short pages, but has_more says continue until page 3.
		writeJSON(rw, http.StatusOK, map[string]any{
			"packages": []PackageRow{{Name: "p" + page, Version: "1", Format: "npm"}},
			"has_more": page != "3",
		})
	}))
	defer srv.Close()

	w := newTestWorker(srv.URL)
	w.enqueueRepo(context.Background(), "r")
	if strings.Join(pages, ",") != "1,2,3" || len(drain(w.queue)) != 3 {
		t.Errorf("pages = %v", pages)
	}
}

func TestTriggerScan_DockerRequestBody(t *testing.T) {
	oa := newFakeOA(t)
	w := newTestWorker(oa.srv.URL, func(c *Config) { c.Scanners = []string{"osv", "trivy"} })
	w.triggerScan(context.Background(), ScanJob{Repo: "dhi-io", Name: "nginx", Version: "1.27", Ecosystem: "docker", ArtifactID: "sha256:" + digestA})

	if len(oa.bodies) != 1 {
		t.Fatalf("bodies = %v", oa.bodies)
	}
	body := oa.bodies[0]
	if body["ecosystem"] != "docker" || body["artifact_id"] != "sha256:"+digestA {
		t.Errorf("body = %v", body)
	}
	if _, ok := body["package_name"]; ok {
		t.Errorf("docker scan must not send package_name: %v", body)
	}
	if fmt.Sprint(body["scanners"]) != "[osv trivy]" {
		t.Errorf("scanners = %v", body["scanners"])
	}
}

func TestTriggerScan_NoSBOMIsWarning(t *testing.T) {
	buf := testutil.CaptureLog(t)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.WriteString(rw, `{"error":"no_sbom"}`)
	}))
	defer srv.Close()

	newTestWorker(srv.URL).triggerScan(context.Background(), ScanJob{Repo: "d", Name: "nginx", Version: "1", Ecosystem: "docker", ArtifactID: "sha256:" + digestA})
	out := buf.String()
	if !strings.Contains(out, "[WARN]  Scan skipped for d/nginx@1 -> HTTP 422") || strings.Contains(out, "[ERROR]") {
		t.Errorf("422 should be a warning\n%s", out)
	}
}

func TestTriggerScan_ResolvesWebhookJob(t *testing.T) {
	oa := newFakeOA(t)
	oa.packages["npm"] = []map[string]string{
		{"name": "lodash", "version": "4.17.20"},
		{"name": "lodash", "version": "4.17.21"},
	}
	w := newTestWorker(oa.srv.URL)
	w.triggerScan(context.Background(), ScanJob{Repo: "npm", Name: "lodash", Version: "4.17.21"})

	if len(oa.bodies) != 1 || oa.bodies[0]["artifact_id"] != "id-lodash@4.17.21" || oa.bodies[0]["ecosystem"] != "npm" {
		t.Errorf("bodies = %v", oa.bodies)
	}
}

func TestTriggerScan_UnresolvableWebhookJobIsSkipped(t *testing.T) {
	buf := testutil.CaptureLog(t)
	oa := newFakeOA(t)
	oa.packages["d"] = []map[string]string{{"name": "nginx/blobs/sha256:" + digestA, "version": "", "format": "docker"}}

	w := newTestWorker(oa.srv.URL)
	w.triggerScan(context.Background(), ScanJob{Repo: "npm", Name: "missing", Version: "1"})
	w.triggerScan(context.Background(), ScanJob{Repo: "d", Name: "nginx/blobs/sha256:" + digestA})

	out := buf.String()
	for _, want := range []string{
		"[WARN]  Scan skipped for npm/missing@1: package not found in repository listing",
		"[WARN]  Scan skipped for d/nginx/blobs/sha256:" + digestA + ": not scannable: docker layer blobs",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}
	if oa.scanCount() != 0 {
		t.Errorf("no scan should be requested, got %v", oa.scans)
	}
}

// ---------------------------------------------------------------------------
// Multiple scanners
// ---------------------------------------------------------------------------

func TestParseScanners(t *testing.T) {
	got, err := parseScanners(" OSV, trivy ,grype,osv ")
	if err != nil || fmt.Sprint(got) != "[osv trivy grype]" {
		t.Errorf("parseScanners = %v, %v", got, err)
	}
	if got, err := parseScanners(""); err != nil || got != nil {
		t.Errorf("empty = %v, %v", got, err)
	}
	if _, err := parseScanners("osv,snyk"); err == nil || !strings.Contains(err.Error(), `unknown scanner "snyk"`) {
		t.Errorf("expected error for unknown scanner, got %v", err)
	}
}

func TestScannersFor_EcosystemSupport(t *testing.T) {
	oa := newFakeOA(t)
	oa.scannerReady = map[string]bool{"osv": true, "trivy": true, "grype": true}
	w := newTestWorker(oa.srv.URL, func(c *Config) { c.Scanners = []string{"osv", "trivy", "grype"} })

	tests := []struct {
		ecosystem string
		want      string
	}{
		{"npm", "[osv trivy grype]"},
		{"docker", "[osv trivy grype]"},
		{"apk", "[osv trivy grype]"},
		{"composer", "[osv trivy grype]"},
		{"pub", "[osv trivy grype]"},
		{"cran", "[osv]"}, // trivy and grype do not support CRAN
	}
	for _, tt := range tests {
		got := w.scannersFor(context.Background(), ScanJob{Repo: "r", Name: "p", Version: "1", Ecosystem: tt.ecosystem})
		if fmt.Sprint(got) != tt.want {
			t.Errorf("%s: scanners = %v, want %s", tt.ecosystem, got, tt.want)
		}
	}
	if oa.scannerChecks != 1 {
		t.Errorf("readiness checked %d times, want 1 (cached)", oa.scannerChecks)
	}
}

func TestScannersFor_FallsBackToOSV(t *testing.T) {
	oa := newFakeOA(t)
	oa.scannerReady = map[string]bool{"osv": true, "trivy": false}
	w := newTestWorker(oa.srv.URL, func(c *Config) { c.Scanners = []string{"trivy"} })

	got := w.scannersFor(context.Background(), ScanJob{Repo: "r", Ecosystem: "npm"})
	if fmt.Sprint(got) != "[osv]" {
		t.Errorf("scanners = %v, want [osv]", got)
	}
}

func TestScannersFor_NotConfiguredUsesServerDefault(t *testing.T) {
	w := newTestWorker("http://unused.invalid")
	if got := w.scannersFor(context.Background(), ScanJob{Ecosystem: "npm"}); got != nil {
		t.Errorf("scanners = %v, want nil", got)
	}
}

func TestScannersFor_OnlyOSVSkipsReadinessCheck(t *testing.T) {
	oa := newFakeOA(t)
	oa.scannerReady = map[string]bool{"osv": true}
	w := newTestWorker(oa.srv.URL, func(c *Config) { c.Scanners = []string{"osv"} })
	w.scannersFor(context.Background(), ScanJob{Repo: "r", Ecosystem: "npm"})
	if oa.scannerChecks != 0 {
		t.Errorf("osv is always ready; readiness should not be checked, got %d checks", oa.scannerChecks)
	}
}

func TestScannersFor_DropsNotReadyAndRecovers(t *testing.T) {
	buf := testutil.CaptureLog(t)
	oa := newFakeOA(t)
	oa.scannerReady = map[string]bool{"osv": true, "trivy": false} // grype not installed: not reported
	w := newTestWorker(oa.srv.URL, func(c *Config) { c.Scanners = []string{"osv", "trivy", "grype"} })
	job := ScanJob{Repo: "r", Ecosystem: "npm"}

	if got := w.scannersFor(context.Background(), job); fmt.Sprint(got) != "[osv]" {
		t.Errorf("scanners = %v, want [osv]", got)
	}
	out := buf.String()
	for _, want := range []string{
		"[WARN]  Scanner trivy is not ready on OpenArtifact (scanner_db_unavailable: download the vulnerability database)",
		"[WARN]  Scanner grype is not ready on OpenArtifact (not reported by the server)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}

	// Second call within the TTL: cached, no repeated warnings.
	w.scannersFor(context.Background(), job)
	if n := strings.Count(buf.String(), "Scanner trivy is not ready"); n != 1 {
		t.Errorf("warning logged %d times, want 1", n)
	}

	// trivy's database finished downloading; a new sweep re-checks.
	oa.mu.Lock()
	oa.scannerReady["trivy"] = true
	oa.mu.Unlock()
	w.scanners.invalidate()
	if got := w.scannersFor(context.Background(), job); fmt.Sprint(got) != "[osv trivy]" {
		t.Errorf("scanners = %v, want [osv trivy]", got)
	}
	if !strings.Contains(buf.String(), "[INFO]  Scanner trivy is ready again") {
		t.Errorf("missing recovery message\n%s", buf.String())
	}
}

func TestScannersFor_ReadinessCheckFailureUsesConfigured(t *testing.T) {
	buf := testutil.CaptureLog(t)
	oa := newFakeOA(t) // scannerReady nil -> endpoint answers 404
	w := newTestWorker(oa.srv.URL, func(c *Config) { c.Scanners = []string{"osv", "grype"} })

	if got := w.scannersFor(context.Background(), ScanJob{Repo: "r", Ecosystem: "npm"}); fmt.Sprint(got) != "[osv grype]" {
		t.Errorf("scanners = %v, want [osv grype]", got)
	}
	if !strings.Contains(buf.String(), "[WARN]  Could not check scanner readiness") {
		t.Errorf("missing warning\n%s", buf.String())
	}
}

func TestEndToEnd_MultipleScannersPerEcosystem(t *testing.T) {
	buf := testutil.CaptureLog(t)
	oa := newFakeOA(t)
	oa.scannerReady = map[string]bool{"osv": true, "trivy": true, "grype": true}
	oa.repos = []Repository{{Name: "npm"}, {Name: "charts"}}
	oa.packages["npm"] = []map[string]string{{"name": "lodash", "version": "4"}}
	oa.packages["charts"] = []map[string]string{{"name": "nginx", "version": "1.0", "format": "helm"}}

	w := newTestWorker(oa.srv.URL, func(c *Config) { c.Scanners = []string{"osv", "trivy", "grype"} })
	w.runFullScan(context.Background())
	for len(w.queue) > 0 {
		w.triggerScan(context.Background(), <-w.queue)
	}

	got := map[string]string{}
	for _, b := range oa.bodies {
		got[fmt.Sprint(b["package_name"])] = fmt.Sprint(b["scanners"])
	}
	if got["lodash"] != "[osv trivy grype]" || got["nginx"] != "" {
		t.Errorf("scanners per package = %v", got)
	}
	if !strings.Contains(buf.String(), "scanners osv,trivy,grype)") {
		t.Errorf("INFO line should name the scanners\n%s", buf.String())
	}
}

func TestEnqueueRepo_CapsSkipDebugLines(t *testing.T) {
	buf := testutil.CaptureLog(t)
	oa := newFakeOA(t)
	for i := range 50 {
		oa.packages["debian"] = append(oa.packages["debian"], map[string]string{"name": fmt.Sprintf("pool/p%d.deb", i), "version": "", "format": "deb"})
	}
	w := newTestWorker(oa.srv.URL, func(c *Config) { c.Debug = true })
	w.queue = make(chan ScanJob, 10)
	w.enqueueRepo(context.Background(), "debian")

	out := buf.String()
	if n := strings.Count(out, "[debian] skip "); n != skipExamples {
		t.Errorf("logged %d skip lines, want %d\n%s", n, skipExamples, out)
	}
	if !strings.Contains(out, "further rows skipped") || !strings.Contains(out, "Queued 0 scans, skipped 50 files without a package version (proxy indexes and metadata)") {
		t.Errorf("missing cap notice or summary\n%s", out)
	}
}
