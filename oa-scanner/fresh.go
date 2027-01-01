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
	kind := "vuln"
	if job.License {
		kind = "license"
	} else if scanners := w.scannersFor(ctx, job); scanners != nil {
		sorted := slices.Clone(scanners)
		slices.Sort(sorted)
		want = strings.Join(sorted, ",")
	}

	var last time.Time
	for _, s := range w.pastScans(ctx, job.scanRepo(), kind)[job.ArtifactID] {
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
// sweep. kind is "vuln" or "license". A failed read is logged and treated as
// "no scans": the artifacts are scanned as before.
func (w *ScannerWorker) pastScans(ctx context.Context, repo, kind string) map[string][]pastScan {
	h := &w.history
	h.mu.Lock()
	defer h.mu.Unlock()
	key := repo
	if kind != "vuln" {
		key = kind + "|" + repo
	}
	if scans, ok := h.repos[key]; ok {
		return scans
	}

	scans, err := w.listScans(ctx, repo, kind)
	if err != nil {
		logWarn("[%s] Could not read the stored scans (%v); every artifact of the repository is scanned", repo, err)
		scans = map[string][]pastScan{}
	} else {
		w.debugf("[%s] %d artifacts have a stored scan; those scanned after the last scheduled scan are skipped", repo, len(scans))
	}
	if h.repos == nil {
		h.repos = map[string]map[string][]pastScan{}
	}
	h.repos[key] = scans
	return scans
}

// listScans reads every page of GET /api/v1/repositories/{repo}/<kind>/scans.
// Only scans that finished (completed) count, and scans being redone
// (scanning) that have the date of their earlier run.
func (w *ScannerWorker) listScans(ctx context.Context, repo, kind string) (map[string][]pastScan, error) {
	out := map[string][]pastScan{}
	for page := 1; ; page++ {
		more, err := w.listScanPage(ctx, repo, kind, page, out)
		if err != nil || !more {
			return out, err
		}
	}
}

// listScanPage adds one page of stored scans to out and reports whether there
// are more.
func (w *ScannerWorker) listScanPage(ctx context.Context, repo, kind string, page int, out map[string][]pastScan) (bool, error) {
	reqURL := fmt.Sprintf("%s/api/v1/repositories/%s/%s/scans?page=%d&per_page=100", w.cfg.BaseURL, url.PathEscape(repo), kind, page)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return false, err
	}
	if w.cfg.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+w.cfg.APIToken)
	}
	resp, err := w.doWithRetry(ctx, req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return false, fmt.Errorf("GET …/%s/scans returned HTTP %d: %s", kind, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var result struct {
		Scans []struct {
			ArtifactID string  `json:"artifact_id"`
			Scanner    string  `json:"scanner"`
			ScanStatus string  `json:"scan_status"`
			ScannedAt  *string `json:"scanned_at"`
		} `json:"scans"`
		HasMore bool `json:"has_more"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return false, fmt.Errorf("decode scans: %w", err)
	}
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
	return result.HasMore && len(result.Scans) > 0, nil
}
