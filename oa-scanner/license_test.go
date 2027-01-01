package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"oa-scanner/internal/testutil"
	"strings"
	"testing"
	"time"
)

func TestLicenseJobFor(t *testing.T) {
	tests := []struct {
		format, name, version, filename string
		want                            string // empty: no license scan
	}{
		{"npm", "lodash/-/lodash-4.17.20.tgz", "", "", "lodash@4.17.20"},
		{"npm", "lodash", "4.17.20", "lodash-4.17.20.tgz", "lodash@4.17.20"},
		{"npm", "lodash", "", "", ""},
		{"composer", "dists/a/b/1.0.0/0a1b.zip", "", "", "a/b@1.0.0"},
		{"helm", "charts/redis-1.2.3.tgz", "", "", "redis@1.2.3"},
		{"maven", "commons-io/commons-io/2.6/commons-io-2.6.pom", "", "", "commons-io:commons-io@2.6"},
		{"maven", "commons-io/commons-io/2.6/commons-io-2.6.jar", "", "", ""}, // declared in the .pom
		{"maven", "commons-io/commons-io/2.6/commons-io-2.6.pom.sha1", "", "", ""},
		{"nuget", "v3/package/a/1.0.0/a.1.0.0.nupkg", "", "", "a@1.0.0"},
		{"pypi", "files/jinja2/jinja2-3.1.0-py3-none-any.whl", "", "", "jinja2@3.1.0"},
		{"pypi", "files/jinja2/jinja2-3.1.0-py3-none-any.whl.metadata", "", "", ""},
		{"rubygems", "gems/rack-2.2.3.gem", "", "", "rack@2.2.3"},
		{"cargo", "time", "0.1.43", "time-0.1.43.crate", "time@0.1.43"},
		{"cargo", "api/v1/crates/time/0.1.43/download", "", "", ""}, // OpenArtifact cannot read it under this name
		{"deb", "curl", "7.88.1-10", "curl_7.88.1-10_amd64.deb", ""},
		{"docker", "nginx", "1.27", "sha256:" + digestA, ""},
	}
	for _, tt := range tests {
		t.Run(tt.format+" "+tt.name, func(t *testing.T) {
			job, reason := licenseJobFor("r", PackageRow{ID: "row-1", Name: tt.name, Version: tt.version, Format: tt.format, Filename: tt.filename})
			got := ""
			if reason == "" {
				got = job.Name + "@" + job.Version
				if !job.License || job.ArtifactID != "row-1" {
					t.Errorf("job = %+v", job)
				}
			}
			if got != tt.want {
				t.Errorf("licenseJobFor = %q (%s), want %q", got, reason, tt.want)
			}
		})
	}
}

// licenseOA answers license scans with one result and everything else like fakeOA.
func licenseOA(t *testing.T, oa *fakeOA, status int, result string) (baseURL string, bodies *[]string) {
	t.Helper()
	bodies = &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/license/scan") {
			b, _ := io.ReadAll(r.Body)
			*bodies = append(*bodies, r.URL.Path+" "+string(b))
			rw.WriteHeader(status)
			_, _ = io.WriteString(rw, result)
			return
		}
		oa.serve(rw, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, bodies
}

func TestSweep_ScansLicenses(t *testing.T) {
	buf := testutil.CaptureLog(t)
	oa := newFakeOA(t)
	oa.repos = []Repository{{Name: "mvn"}}
	oa.packages["mvn"] = []map[string]string{
		{"id": "row-jar", "name": "g/a/1.0/a-1.0.jar", "version": "", "format": "maven"},
		{"id": "row-pom", "name": "g/a/1.0/a-1.0.pom", "version": "", "format": "maven"},
	}
	url, bodies := licenseOA(t, oa, http.StatusOK, `{"licenses":["GPL-3.0-only"],"unresolved_licenses":["Custom"],"quarantined":true,
		"policy_violations":[{"policy_name":"no-gpl","action":"block","violation":"denied license GPL-3.0-only"}]}`)

	run := func(licenses bool) {
		w := newTestWorker(url, func(c *Config) { c.ScanLicenses = licenses })
		w.runFullScan(context.Background())
		for _, job := range drain(w.queue) {
			w.triggerScan(context.Background(), job)
		}
	}
	run(false)
	if len(*bodies) != 0 || oa.scanCount() != 1 {
		t.Fatalf("switched off: %d license scans, %d scans", len(*bodies), oa.scanCount())
	}
	run(true)
	if want := `[/api/v1/repositories/mvn/license/scan {"artifact_id":"row-pom"}]`; fmt.Sprint(*bodies) != want {
		t.Errorf("license scans = %v, want %s", *bodies, want)
	}
	if oa.scanCount() != 2 {
		t.Errorf("vulnerability scans = %v, want the jar once more", oa.scans)
	}
	for _, want := range []string{
		"[mvn] Queued 1 license scans",
		"[INFO]  License of mvn/g:a@1.0: GPL-3.0-only (not recognized: Custom)",
		`[WARN]  License policy "no-gpl" (block) violated by mvn/g:a@1.0: denied license GPL-3.0-only`,
		"[WARN]  mvn/g:a@1.0 is quarantined by a license policy",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("log lacks %q\n%s", want, buf)
		}
	}
}

func TestScanLicense_Refused(t *testing.T) {
	job := npmJob
	job.License = true

	buf := testutil.CaptureLog(t)
	url, _ := licenseOA(t, newFakeOA(t), http.StatusUnprocessableEntity, `{"code":"unreadable_artifact"}`)
	newTestWorker(url).triggerScan(context.Background(), job)
	if !strings.Contains(buf.String(), "[WARN]  License of npm/lodash@4 could not be read -> HTTP 422") {
		t.Errorf("missing warning\n%s", buf)
	}

	url, _ = licenseOA(t, newFakeOA(t), http.StatusForbidden, `{"error":"forbidden","action":"manage"}`)
	w := newTestWorker(url)
	w.triggerScan(context.Background(), job)
	if !w.isDenied("npm") {
		t.Error("a 403 does not pause the repository")
	}
}

func TestWebhook_ScansLicense(t *testing.T) {
	oa := newFakeOA(t)
	oa.packages["npm"] = []map[string]string{{"name": "lodash", "version": "4", "filename": "lodash-4.tgz"}}
	url, bodies := licenseOA(t, oa, http.StatusOK, `{"licenses":["MIT"]}`)
	w := newTestWorker(url, func(c *Config) { c.ScanLicenses = true })

	rec := httptest.NewRecorder()
	w.handleWebhook(rec, httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(
		`{"event":"package.published","repository":"npm","package":{"name":"lodash","version":"4"}}`)))
	for _, job := range drain(w.queue) {
		w.triggerScan(context.Background(), job)
	}
	if oa.scanCount() != 1 || len(*bodies) != 1 {
		t.Errorf("scans = %v, license scans = %v; want one of each", oa.scans, *bodies)
	}
}

// The stored scans are paged; an artifact on a later page is fresh too, and
// license scans are looked up apart from vulnerability scans.
func TestRecentlyScanned_ReadsEveryPageAndKind(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		id := "row-1"
		if strings.HasSuffix(r.URL.Path, "/vuln/scans") {
			id = "row-v" + r.URL.Query().Get("page")
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"scans":    []map[string]any{storedScan(id, "osv", "completed", time.Now())},
			"has_more": r.URL.Query().Get("page") == "1" && id != "row-1",
		})
	}))
	t.Cleanup(srv.Close)
	w := newTestWorker(srv.URL, func(c *Config) { c.CronEnabled = true; c.ScanCron = "0 0 1 1 *" })

	for _, tt := range []struct {
		id      string
		license bool
		want    bool
	}{{"row-v1", false, true}, {"row-v2", false, true}, {"row-1", false, false}, {"row-1", true, true}, {"row-v1", true, false}} {
		job := ScanJob{Repo: "r", Ecosystem: "npm", ArtifactID: tt.id, License: tt.license, SkipIfFresh: true}
		if got := w.recentlyScanned(context.Background(), job); got != tt.want {
			t.Errorf("%s (license %v): recently scanned = %v, want %v", tt.id, tt.license, got, tt.want)
		}
	}
}
