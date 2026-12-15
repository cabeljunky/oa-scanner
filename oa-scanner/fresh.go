package main

// Startup scans skip artifacts that OpenArtifact already scanned after the
// last scheduled (cron) scan: a restart, or a config change that restarts the
// process, would otherwise scan every image again although the next cron
// sweep is the one due to rescan them.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/robfig/cron/v3"
)

// pastScan is one stored vulnerability scan of an artifact.
type pastScan struct {
	scanner   string // the scanners, sorted and joined by "," as OpenArtifact stores them
	scannedAt time.Time
}

// scanHistory caches GET …/vuln/scans per repository for one sweep:
// repository -> artifact id -> stored scans.
type scanHistory struct {
	mu    sync.Mutex
	repos map[string]map[string][]pastScan
}

func (h *scanHistory) reset() {
	h.mu.Lock()
	h.repos = nil
	h.mu.Unlock()
}

// recentlyScanned reports whether job may be skipped because OpenArtifact
// holds a finished scan of it, by the scanners this scan would use, that is
// newer than the last scheduled run of OA_SCAN_CRON: no cron run has come due
// since that scan. Only startup jobs (SkipIfFresh) are ever skipped; with the
// cron scan disabled nothing is, as the startup scan is then the only rescan.
func (w *ScannerWorker) recentlyScanned(ctx context.Context, job ScanJob) bool {
	if !job.SkipIfFresh || job.ArtifactID == "" || cronDisabled(w.cfg) {
		return false
	}
	schedule, err := cron.ParseStandard(w.cfg.ScanCron)
	if err != nil {
		return false
	}

	var want string
	if scanners := w.scannersFor(ctx, job); scanners != nil {
		sorted := slices.Clone(scanners)
		slices.Sort(sorted)
		want = strings.Join(sorted, ",")
	}

	var last time.Time
	for _, s := range w.pastScans(ctx, job.Repo)[job.ArtifactID] {
		if (want == "" || s.scanner == want) && s.scannedAt.After(last) {
			last = s.scannedAt
		}
	}
	if last.IsZero() {
		return false
	}
	next := schedule.Next(last)
	if !next.After(time.Now()) {
		return false
	}
	w.debugf("scan: skip %s (%s): scanned at %s, the next scheduled scan (%s) is due at %s",
		job, job.ArtifactID, last.Format(time.RFC3339), w.cfg.ScanCron, next.Format(time.RFC3339))
	return true
}

// pastScans returns the stored scans of repo by artifact id, read once per
// sweep. A failed read is logged and treated as "no scans": the artifacts are
// scanned as before.
func (w *ScannerWorker) pastScans(ctx context.Context, repo string) map[string][]pastScan {
	h := &w.history
	h.mu.Lock()
	defer h.mu.Unlock()
	if scans, ok := h.repos[repo]; ok {
		return scans
	}

	scans, err := w.listScans(ctx, repo)
	if err != nil {
		logWarn("[%s] Could not read the stored scans (%v); every artifact of the repository is scanned", repo, err)
		scans = map[string][]pastScan{}
	} else {
		w.debugf("[%s] %d artifacts have a stored scan; those scanned after the last scheduled scan are skipped", repo, len(scans))
	}
	if h.repos == nil {
		h.repos = map[string]map[string][]pastScan{}
	}
	h.repos[repo] = scans
	return scans
}

// listScans reads GET /api/v1/repositories/{repo}/vuln/scans. Only scans that
// finished (completed) count, and scans being redone (scanning) that have
// the date of their earlier run.
func (w *ScannerWorker) listScans(ctx context.Context, repo string) (map[string][]pastScan, error) {
	reqURL := fmt.Sprintf("%s/api/v1/repositories/%s/vuln/scans", w.cfg.BaseURL, url.PathEscape(repo))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	if w.cfg.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+w.cfg.APIToken)
	}
	resp, err := w.doWithRetry(ctx, req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("GET …/vuln/scans returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var result struct {
		Scans []struct {
			ArtifactID string  `json:"artifact_id"`
			Scanner    string  `json:"scanner"`
			ScanStatus string  `json:"scan_status"`
			ScannedAt  *string `json:"scanned_at"`
		} `json:"scans"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode scans: %w", err)
	}

	out := map[string][]pastScan{}
	for _, s := range result.Scans {
		if s.ScannedAt == nil || (s.ScanStatus != "completed" && s.ScanStatus != "scanning") {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, *s.ScannedAt)
		if err != nil {
			continue
		}
		out[s.ArtifactID] = append(out[s.ArtifactID], pastScan{scanner: s.Scanner, scannedAt: at})
	}
	return out, nil
}
