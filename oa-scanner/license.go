package main

// License scans. OpenArtifact reads the licenses a package declares from its
// stored file, checks them against the license policies and keeps the result.
// A violated policy with action "block" quarantines the file.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
)

// licenseFiles are the package files OpenArtifact reads a license from, by
// format. Any other file would be stored as "no license", which says nothing.
// A Maven package declares its license in the .pom, not in the jar. Images are
// left out: their licenses come from the SBOM, when OpenArtifact ingests it.
var licenseFiles = map[string][]string{
	"cargo":    {".crate"},
	"composer": {".zip"},
	"helm":     {".tgz", ".tar.gz"},
	"maven":    {".pom"},
	"npm":      {".tgz", ".tar.gz"},
	"nuget":    {".nupkg"},
	"pypi":     {".whl", ".zip", ".tar.gz", ".tgz", ".tar.bz2"},
	"rubygems": {".gem"},
}

// licenseJobFor maps a package listing row to a license scan. It returns a
// non-empty reason when OpenArtifact cannot read a license from the file.
func licenseJobFor(repo string, row PackageRow) (ScanJob, string) {
	format := strings.ToLower(row.Format)
	suffixes := licenseFiles[format]
	if suffixes == nil {
		return ScanJob{}, format + " packages (OpenArtifact reads no license from them)"
	}
	file := row.Filename
	if file == "" || row.Version == "" { // a cached file is listed with its path as the name
		file = row.Name
	}
	readable := false
	for _, s := range suffixes {
		readable = readable || strings.HasSuffix(strings.ToLower(file), s)
	}
	if !readable || row.ID == "" {
		return ScanJob{}, "files without license metadata"
	}

	job := ScanJob{Repo: repo, Name: row.Name, Version: row.Version, Ecosystem: format, ArtifactID: row.ID, License: true}
	if row.Version == "" {
		if format == "maven" {
			file = strings.TrimSuffix(file, path.Ext(file)) + ".jar" // a .pom is named like its jar
		}
		name, version, ok := cachedPackage(format, file)
		if !ok {
			return ScanJob{}, "files without license metadata"
		}
		job.Name, job.Version, job.Cached = name, version, true
	}
	return job, ""
}

// licenseResult is the answer of POST …/license/scan.
type licenseResult struct {
	Licenses    []string `json:"licenses"`
	Unresolved  []string `json:"unresolved_licenses"`
	Quarantined bool     `json:"quarantined"`
	Violations  []struct {
		PolicyName string `json:"policy_name"`
		Action     string `json:"action"`
		Violation  string `json:"violation"`
	} `json:"policy_violations"`
}

// scanLicense runs the license scan of one package file. Unlike a
// vulnerability scan it is finished when OpenArtifact answers.
func (w *ScannerWorker) scanLicense(ctx context.Context, job ScanJob) {
	if !job.resolved() {
		resolved, err := w.resolveJob(ctx, job, licenseJobFor)
		if err != nil {
			// The vulnerability scan of the same webhook reports a missing package.
			w.debugf("license: skipped %s: %v", job, err)
			return
		}
		job = resolved
	}
	if w.recentlyScanned(ctx, job) {
		return
	}

	status, body, err := w.requestLicenseScan(ctx, job)
	switch {
	case err != nil:
		logError("License scan failed for %s: %v", job, err)
		return
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		w.markDenied(job, status, body)
		return
	case status == http.StatusUnprocessableEntity:
		logWarn("License of %s could not be read -> HTTP %d: %s", job, status, strings.TrimSpace(string(body)))
		return
	case status != http.StatusOK:
		logError("License scan failed for %s -> HTTP %d: %s", job, status, strings.TrimSpace(string(body)))
		return
	}

	var res licenseResult
	if err := json.Unmarshal(body, &res); err != nil {
		logError("License scan of %s: decode response: %v", job, err)
		return
	}
	found := "none declared"
	if len(res.Licenses) > 0 {
		found = strings.Join(res.Licenses, ", ")
	}
	if len(res.Unresolved) > 0 {
		found += " (not recognized: " + strings.Join(res.Unresolved, ", ") + ")"
	}
	logInfo("License of %s: %s", job, found)
	for _, v := range res.Violations {
		logWarn("License policy %q (%s) violated by %s: %s", v.PolicyName, v.Action, job, v.Violation)
	}
	if res.Quarantined {
		logWarn("%s is quarantined by a license policy: OpenArtifact refuses its download until an administrator approves it", job)
	}
}

func (w *ScannerWorker) requestLicenseScan(ctx context.Context, job ScanJob) (int, []byte, error) {
	payload, err := json.Marshal(map[string]string{"artifact_id": job.ArtifactID})
	if err != nil {
		return 0, nil, err
	}
	reqURL := fmt.Sprintf("%s/api/v1/repositories/%s/license/scan", w.cfg.BaseURL, url.PathEscape(job.Repo))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	if w.cfg.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+w.cfg.APIToken)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.doWithRetry(ctx, req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, errors.Join(errors.New("read response"), err)
	}
	return resp.StatusCode, body, nil
}
