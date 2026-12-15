package main

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"oa-scanner/internal/testutil"
)

// storedScan is one row of GET …/vuln/scans.
func storedScan(artifactID, scanner, status string, at time.Time) map[string]any {
	return map[string]any{"artifact_id": artifactID, "scanner": scanner, "scan_status": status, "scanned_at": at.Format(time.RFC3339Nano)}
}

// startupScans runs the startup sweep and works off its queue; it returns
// the scans OpenArtifact was asked for.
func startupScans(t *testing.T, w *ScannerWorker, oa *fakeOA) []string {
	t.Helper()
	if !w.runStartupScan(context.Background()) {
		t.Fatal("runStartupScan returned false")
	}
	for _, job := range drain(w.queue) {
		w.triggerScan(context.Background(), job)
	}
	oa.mu.Lock()
	defer oa.mu.Unlock()
	return slices.Clone(oa.scans)
}

func TestStartupScan_SkipsArtifactsScannedSinceTheLastCronRun(t *testing.T) {
	buf := testutil.CaptureLog(t)
	oa := newFakeOA(t)
	oa.repos = []Repository{{Name: "npm-local", RepoType: "local"}}
	oa.packages["npm-local"] = []map[string]string{
		{"name": "fresh", "version": "1"},
		{"name": "stale", "version": "1"},
		{"name": "never", "version": "1"},
		{"name": "failed", "version": "1"},
	}
	now := time.Now()
	oa.storedScans = map[string][]map[string]any{"npm-local": {
		storedScan("id-fresh@1", "osv", "completed", now.Add(-time.Minute)),
		storedScan("id-stale@1", "osv", "completed", now.Add(-400*24*time.Hour)),
		storedScan("id-failed@1", "osv", "failed", now.Add(-time.Minute)),
	}}

	// Yearly: what ran a minute ago is before the next run, what ran 400 days ago is not.
	w := newTestWorker(oa.srv.URL, func(c *Config) { c.CronEnabled = true; c.ScanCron = "0 0 1 1 *"; c.Debug = true })
	got := startupScans(t, w, oa)

	want := []string{"npm-local/stale@1", "npm-local/never@1", "npm-local/failed@1"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("scans = %v, want %v", got, want)
	}
	if oa.scanLists != 1 {
		t.Errorf("stored scans read %d times, want once per repository", oa.scanLists)
	}
	if !strings.Contains(buf.String(), "skip npm-local/fresh@1") {
		t.Errorf("skip not logged:\n%s", buf)
	}
}

func TestStartupScan_ScansWhenTheScannersDiffer(t *testing.T) {
	oa := newFakeOA(t)
	oa.repos = []Repository{{Name: "r", RepoType: "local"}}
	oa.packages["r"] = []map[string]string{{"name": "a", "version": "1"}, {"name": "b", "version": "1"}}
	oa.scannerReady = map[string]bool{"osv": true, "trivy": true}
	now := time.Now()
	oa.storedScans = map[string][]map[string]any{"r": {
		storedScan("id-a@1", "osv", "completed", now), // scanned by osv only
		storedScan("id-b@1", "osv,trivy", "completed", now),
	}}

	w := newTestWorker(oa.srv.URL, func(c *Config) {
		c.CronEnabled = true
		c.ScanCron = "0 0 1 1 *"
		c.Scanners = []string{"trivy", "osv"} // other order than OpenArtifact stores
	})
	if got := startupScans(t, w, oa); len(got) != 1 || got[0] != "r/a@1" {
		t.Errorf("scans = %v, want only r/a@1", got)
	}
}

func TestStartupScan_SkipsFreshMultiPlatformIndexAndPlatforms(t *testing.T) {
	now := time.Now()
	w := newTestWorker("http://unused.invalid", func(c *Config) { c.CronEnabled = true; c.ScanCron = "0 0 1 1 *" })
	w.history.repos = map[string]map[string][]pastScan{"img": {
		"sha256:" + digestA: {{scanner: "osv", scannedAt: now}},
		"sha256:" + digestB: {{scanner: "osv", scannedAt: now.Add(-400 * 24 * time.Hour)}},
	}}

	job := ScanJob{Repo: "img", Name: "app", Ecosystem: "docker", ArtifactID: "sha256:" + digestA, SkipIfFresh: true}
	if !w.recentlyScanned(context.Background(), job) {
		t.Error("index scanned a moment ago is not skipped")
	}
	job.ArtifactID = "sha256:" + digestB
	if w.recentlyScanned(context.Background(), job) {
		t.Error("image scanned before the last cron run is skipped")
	}
	job.ArtifactID, job.SkipIfFresh = "sha256:"+digestA, false
	if w.recentlyScanned(context.Background(), job) {
		t.Error("a job outside the startup sweep is skipped")
	}
}

func TestScheduledAndManualSweepsScanEverything(t *testing.T) {
	oa := newFakeOA(t)
	oa.repos = []Repository{{Name: "r", RepoType: "local"}}
	oa.packages["r"] = []map[string]string{{"name": "a", "version": "1"}}
	oa.storedScans = map[string][]map[string]any{"r": {storedScan("id-a@1", "osv", "completed", time.Now())}}

	w := newTestWorker(oa.srv.URL, func(c *Config) { c.CronEnabled = true; c.ScanCron = "0 0 1 1 *" })
	w.runFullScan(context.Background())
	for _, job := range drain(w.queue) {
		w.triggerScan(context.Background(), job)
	}
	if oa.scanCount() != 1 || oa.scanLists != 0 {
		t.Errorf("scans = %v, stored scans read %d times; a cron sweep must rescan without asking", oa.scans, oa.scanLists)
	}
}

func TestStartupScan_CronDisabledScansEverything(t *testing.T) {
	oa := newFakeOA(t)
	oa.repos = []Repository{{Name: "r", RepoType: "local"}}
	oa.packages["r"] = []map[string]string{{"name": "a", "version": "1"}}
	oa.storedScans = map[string][]map[string]any{"r": {storedScan("id-a@1", "osv", "completed", time.Now())}}

	w := newTestWorker(oa.srv.URL, func(c *Config) { c.CronEnabled = false; c.ScanCron = "0 0 1 1 *" })
	if got := startupScans(t, w, oa); len(got) != 1 {
		t.Errorf("scans = %v; without a cron scan the startup scan is the only rescan", got)
	}
}

func TestStartupScan_UnreadableScansScanEverything(t *testing.T) {
	buf := testutil.CaptureLog(t)
	oa := newFakeOA(t) // storedScans nil: …/vuln/scans answers 404
	oa.repos = []Repository{{Name: "r", RepoType: "local"}}
	oa.packages["r"] = []map[string]string{{"name": "a", "version": "1"}, {"name": "b", "version": "1"}}

	w := newTestWorker(oa.srv.URL, func(c *Config) { c.CronEnabled = true; c.ScanCron = "0 0 1 1 *" })
	if got := startupScans(t, w, oa); len(got) != 2 {
		t.Errorf("scans = %v, want both", got)
	}
	if n := strings.Count(buf.String(), "Could not read the stored scans"); n != 1 {
		t.Errorf("warning logged %d times, want once\n%s", n, buf)
	}
}
