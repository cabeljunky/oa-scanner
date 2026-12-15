package main

// OpenArtifact's own SBOM generator, tried before syft.
//
//	POST /api/v1/repositories/{repo}/sbom/generate  {"artifact_id": <listing row id>, "format": "cyclonedx"}
//	GET  /api/v1/repositories/{repo}/sbom           find the new report (generation runs in the background)
//	POST /api/v1/repositories/{repo}/sbom/{id}/attach  sign it and attach it to the image (OCI referrer)
//
// For docker images OpenArtifact does not read the image: the components come
// from the artifact's `dependencies` property, so the document is often empty.
// An empty report is not attached (a scan of an SBOM without packages fails),
// and the next generator (syft) is used.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

var knownSBOMGenerators = []string{"openartifact", "syft"}

// parseSBOMGenerators parses OA_SBOM_GENERATORS, an ordered list.
func parseSBOMGenerators(raw string) ([]string, error) {
	var out []string
	for _, g := range parseCSVList(strings.ToLower(raw)) {
		if !slices.Contains(knownSBOMGenerators, g) {
			return nil, fmt.Errorf("unknown generator %q (allowed: %s)", g, strings.Join(knownSBOMGenerators, ", "))
		}
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no generator given")
	}
	return out, nil
}

type sbomReport struct {
	ID             string    `json:"id"`
	ArtifactID     string    `json:"artifact_id"`
	ComponentCount int       `json:"component_count"`
	Format         string    `json:"format"`
	CreatedAt      time.Time `json:"created_at"`
	GeneratedAt    time.Time `json:"generated_at"`
}

// openArtifactSBOM asks OpenArtifact to generate an SBOM for job's artifact
// and attach it to the image. It returns true when a non-empty SBOM was attached.
func (w *ScannerWorker) openArtifactSBOM(ctx context.Context, job ScanJob) bool {
	if job.RowID == "" {
		w.debugf("sbom: OpenArtifact generator skipped for %s: no package listing id", job)
		return false
	}
	if !w.oaSBOMDone.claim(job.Repo + "|" + job.RowID) {
		w.debugf("sbom: OpenArtifact already generated an SBOM for %s (row %s) in this run", job, job.RowID)
		return false
	}

	logInfo("Generating SBOM with OpenArtifact for %s (artifact %s)", job, job.RowID)
	started := time.Now()
	report, err := w.oaGenerateSBOM(ctx, job)
	if err != nil {
		logWarn("OpenArtifact SBOM generation failed for %s: %v", job, err)
		return false
	}
	if report.ComponentCount == 0 {
		logInfo("OpenArtifact generated an SBOM without components for %s (for images it only lists the artifact's dependencies property); not attached", job)
		return false
	}

	res, status, err := w.oaAttachSBOM(ctx, job.Repo, report.ID)
	if err != nil {
		hint := ""
		if status == http.StatusConflict {
			hint = " (OpenArtifact needs OPENARTIFACT_SECRET_KEY to sign attestations)"
		}
		logWarn("Attaching the OpenArtifact SBOM to %s failed: %v%s", job, err, hint)
		return false
	}
	logInfo("Attached OpenArtifact SBOM to %s (%d components, referrer %s on %s) in %s", job, report.ComponentCount, res.ReferrerDigest, res.Subject, time.Since(started).Round(time.Millisecond))
	return true
}

// oaGenerateSBOM starts the generation and waits for the report.
func (w *ScannerWorker) oaGenerateSBOM(ctx context.Context, job ScanJob) (sbomReport, error) {
	since := time.Now().Add(-time.Second)
	body, _ := json.Marshal(map[string]string{"artifact_id": job.RowID, "format": "cyclonedx"})
	status, respBody, err := w.oaCall(ctx, http.MethodPost, fmt.Sprintf("/api/v1/repositories/%s/sbom/generate", url.PathEscape(job.Repo)), body)
	if err != nil {
		return sbomReport{}, err
	}
	if status >= 300 {
		return sbomReport{}, fmt.Errorf("HTTP %d: %s", status, strings.TrimSpace(string(respBody)))
	}
	// The answer may carry the report; otherwise find it in the list.
	var direct sbomReport
	if json.Unmarshal(respBody, &direct) == nil && direct.ID != "" && !direct.CreatedAt.IsZero() {
		return direct, nil
	}

	attempts := max(w.cfg.SBOMScanRetries, 1)
	for attempt := 1; attempt <= attempts; attempt++ {
		r, ok, err := w.oaFindReport(ctx, job, since)
		if err != nil {
			return sbomReport{}, err
		}
		if ok {
			return r, nil
		}
		w.debugf("sbom: OpenArtifact report for %s not ready (attempt %d/%d)", job, attempt, attempts)
		select {
		case <-ctx.Done():
			return sbomReport{}, ctx.Err()
		case <-time.After(w.cfg.SBOMScanDelay):
		}
	}
	return sbomReport{}, fmt.Errorf("generation started but no report appeared")
}

// oaFindReport returns the newest report for job created after since.
func (w *ScannerWorker) oaFindReport(ctx context.Context, job ScanJob, since time.Time) (sbomReport, bool, error) {
	status, body, err := w.oaCall(ctx, http.MethodGet, fmt.Sprintf("/api/v1/repositories/%s/sbom", url.PathEscape(job.Repo)), nil)
	if err != nil {
		return sbomReport{}, false, err
	}
	if status != http.StatusOK {
		return sbomReport{}, false, fmt.Errorf("list SBOM reports: HTTP %d", status)
	}
	var list struct {
		Reports []sbomReport `json:"reports"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return sbomReport{}, false, fmt.Errorf("decode SBOM reports: %w", err)
	}
	ids := map[string]bool{job.RowID: true, job.ArtifactID: true, job.Name + "@" + job.Version: true}
	var best sbomReport
	found := false
	for _, r := range list.Reports {
		created := r.CreatedAt
		if r.GeneratedAt.After(created) {
			created = r.GeneratedAt
		}
		if !ids[r.ArtifactID] || created.Before(since) {
			continue
		}
		if !found || created.After(best.CreatedAt) {
			best, found = r, true
			best.CreatedAt = created
		}
	}
	return best, found, nil
}

type attachResult struct {
	Subject        string `json:"subject"`
	ReferrerDigest string `json:"referrer_digest"`
	Created        bool   `json:"created"`
}

func (w *ScannerWorker) oaAttachSBOM(ctx context.Context, repo, reportID string) (attachResult, int, error) {
	status, body, err := w.oaCall(ctx, http.MethodPost, fmt.Sprintf("/api/v1/repositories/%s/sbom/%s/attach", url.PathEscape(repo), url.PathEscape(reportID)), nil)
	if err != nil {
		return attachResult{}, 0, err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return attachResult{}, status, fmt.Errorf("HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}
	var res attachResult
	_ = json.Unmarshal(body, &res)
	return res, status, nil
}

// oaCall performs an authenticated OpenArtifact API call.
func (w *ScannerWorker) oaCall(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, w.cfg.BaseURL+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if w.cfg.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+w.cfg.APIToken)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := w.doWithRetry(ctx, req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, data, nil
}

// ---------------------------------------------------------------------------
// SBOM through OpenArtifact's own function (no registry push)
// ---------------------------------------------------------------------------
//
// OpenArtifact cannot store an SBOM document sent to it, but its generator
// merges the artifact's `dependencies` property into the components. So an
// SBOM made elsewhere (syft, the origin) can go in as that property, after
// which OpenArtifact generates, signs and attaches the SBOM itself: nothing
// is pushed to the registry. A property value holds at most 4096 bytes, so
// this only works for small images; larger SBOMs are pushed as a tag
// (OA_SBOM_PUSH=true, the default).

// maxPropertyValue is OpenArtifact's limit for one property value.
const maxPropertyValue = 4096

type sbomComponent struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl"`
}

// componentsFromSBOM reads the components of a CycloneDX or SPDX JSON SBOM
// (or an in-toto statement holding one). Only components with a package URL
// are kept: without it OpenArtifact cannot match them to an ecosystem.
func componentsFromSBOM(doc []byte) []sbomComponent {
	if st, ok := decodeStatement(doc); ok && len(st.Predicate) > 0 {
		doc = st.Predicate
	}
	type cdxComp struct {
		Name       string    `json:"name"`
		Version    string    `json:"version"`
		PURL       string    `json:"purl"`
		Components []cdxComp `json:"components"`
	}
	var probe struct {
		Components []cdxComp `json:"components"`
		Packages   []struct {
			Name         string `json:"name"`
			VersionInfo  string `json:"versionInfo"`
			ExternalRefs []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if json.Unmarshal(doc, &probe) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []sbomComponent
	add := func(c sbomComponent) {
		if c.PURL == "" || seen[c.PURL] {
			return
		}
		seen[c.PURL] = true
		out = append(out, c)
	}
	var walk func([]cdxComp)
	walk = func(cs []cdxComp) {
		for _, c := range cs {
			add(sbomComponent{Name: c.Name, Version: c.Version, PURL: c.PURL})
			walk(c.Components)
		}
	}
	walk(probe.Components)
	for _, p := range probe.Packages {
		for _, r := range p.ExternalRefs {
			if r.Type == "purl" {
				add(sbomComponent{Name: p.Name, Version: p.VersionInfo, PURL: r.Locator})
			}
		}
	}
	return out
}

// mergeDependencies merges comps into an existing `dependencies` property
// value (keeping its entries) and returns the new value.
func mergeDependencies(existing string, comps []sbomComponent) (string, error) {
	var entries []map[string]any
	if strings.TrimSpace(existing) != "" {
		if err := json.Unmarshal([]byte(existing), &entries); err != nil {
			return "", fmt.Errorf("existing dependencies property is not a JSON array: %w", err)
		}
	}
	have := map[string]bool{}
	for _, e := range entries {
		if p, _ := e["purl"].(string); p != "" {
			have[p] = true
		}
	}
	for _, c := range comps {
		if have[c.PURL] {
			continue
		}
		e := map[string]any{"name": c.Name, "purl": c.PURL}
		if c.Version != "" {
			e["version"] = c.Version
		}
		entries = append(entries, e)
	}
	b, err := json.Marshal(entries)
	return string(b), err
}

// openArtifactSBOMFrom attaches an SBOM with comps through OpenArtifact's
// SBOM function. It returns false and the reason when that is not possible;
// the artifact's properties are then left as they were.
func (w *ScannerWorker) openArtifactSBOMFrom(ctx context.Context, job ScanJob, comps []sbomComponent, source string) (bool, string) {
	switch {
	case job.RowID == "":
		return false, "the image has no package listing id"
	case job.Platform != "":
		return false, fmt.Sprintf("OpenArtifact attaches its SBOM to the tag's image, not to platform %s", job.Platform)
	case len(comps) == 0:
		return false, "the SBOM has no components with a package URL"
	}

	props, err := w.oaGetProperties(ctx, job)
	if err != nil {
		return false, fmt.Sprintf("cannot read the artifact properties: %v", err)
	}
	old, hadOld := props["dependencies"]
	value, err := mergeDependencies(old, comps)
	if err != nil {
		return false, err.Error()
	}
	if len(value) > maxPropertyValue {
		return false, fmt.Sprintf("%d components need %d bytes, an OpenArtifact property holds at most %d", len(comps), len(value), maxPropertyValue)
	}

	restore := func() {
		var err error
		if hadOld {
			err = w.oaPatchProperties(ctx, job, map[string]string{"dependencies": old})
		} else {
			err = w.oaDeleteProperty(ctx, job, "dependencies")
		}
		if err != nil {
			logWarn("Restoring the dependencies property of %s failed: %v", job, err)
		}
	}

	if err := w.oaPatchProperties(ctx, job, map[string]string{"dependencies": value}); err != nil {
		return false, fmt.Sprintf("cannot set the dependencies property: %v", err)
	}
	report, err := w.oaGenerateSBOM(ctx, job)
	if err != nil {
		restore()
		return false, fmt.Sprintf("OpenArtifact SBOM generation failed: %v", err)
	}
	if report.ComponentCount == 0 {
		restore()
		return false, "OpenArtifact generated an SBOM without components"
	}
	res, status, err := w.oaAttachSBOM(ctx, job.Repo, report.ID)
	if err != nil {
		restore()
		reason := fmt.Sprintf("attaching failed: %v", err)
		if status == http.StatusConflict {
			reason += " (OpenArtifact needs OPENARTIFACT_SECRET_KEY to sign attestations)"
		}
		return false, reason
	}
	if res.Subject != "" && res.Subject != job.ArtifactID {
		return false, fmt.Sprintf("OpenArtifact attached the SBOM to %s, not to %s", res.Subject, job.ArtifactID)
	}
	logInfo("Attached SBOM to %s through OpenArtifact (%d components from %s via the dependencies property; report %d components); nothing pushed", job, len(comps), source, report.ComponentCount)
	return true, ""
}

func (w *ScannerWorker) propertiesPath(job ScanJob) string {
	return fmt.Sprintf("/api/v1/repositories/%s/artifacts/%s/properties", url.PathEscape(job.Repo), url.PathEscape(job.RowID))
}

func (w *ScannerWorker) oaGetProperties(ctx context.Context, job ScanJob) (map[string]string, error) {
	status, body, err := w.oaCall(ctx, http.MethodGet, w.propertiesPath(job), nil)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return map[string]string{}, nil
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}
	props := map[string]string{}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &props); err != nil {
			return nil, err
		}
	}
	return props, nil
}

func (w *ScannerWorker) oaPatchProperties(ctx context.Context, job ScanJob, props map[string]string) error {
	body, _ := json.Marshal(props)
	status, resp, err := w.oaCall(ctx, http.MethodPatch, w.propertiesPath(job), body)
	if err != nil {
		return err
	}
	if status >= 300 {
		return fmt.Errorf("HTTP %d: %s", status, strings.TrimSpace(string(resp)))
	}
	return nil
}

func (w *ScannerWorker) oaDeleteProperty(ctx context.Context, job ScanJob, key string) error {
	status, resp, err := w.oaCall(ctx, http.MethodDelete, w.propertiesPath(job)+"/"+url.PathEscape(key), nil)
	if err != nil {
		return err
	}
	if status >= 300 && status != http.StatusNotFound {
		return fmt.Errorf("HTTP %d: %s", status, strings.TrimSpace(string(resp)))
	}
	return nil
}
