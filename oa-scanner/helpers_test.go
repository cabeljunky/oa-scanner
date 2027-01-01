package main

// Test fixtures shared by the package's tests that depend on the scanner's
// own types: the mock OpenArtifact API, the test worker and the fake SBOM
// generator. Fixtures without such dependencies live in internal/testutil.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Two well-formed sha256 digests (hex) used as image digests in tests.
const (
	digestA = "36ac2ced670f35ea8684308a4d3a601a2325b853b0513b362923576b07121cf6"
	digestB = "2be7e251c8b28771bc94a044f0a5c9776c07a805033c4da187461549ada40077"
)

// fakeOA is a minimal in-memory OpenArtifact API.
type fakeOA struct {
	t        *testing.T
	mu       sync.Mutex
	repos    []Repository
	packages map[string][]map[string]string // repo -> packages
	scans    []string                       // "repo/name@version" or "repo/docker:<digest>"
	bodies   []map[string]any               // raw scan request bodies
	authSeen []string
	srv      *httptest.Server

	scannerReady  map[string]bool // GET …/vuln/scanners; nil = endpoint answers 404
	scannerChecks int

	noSBOM       map[string]bool   // docker digests that answer 422 no_sbom
	noSBOMCount  map[string]int    // docker digests that answer 422 no_sbom this many times
	repoTypes    map[string]string // GET /api/v1/repository/{name}
	repoUpstream map[string]string // upstream_url per repository
	repoFormats  map[string]string // format per repository
	vex          map[string]map[string]vexStatement
	vexPuts      int

	// OpenArtifact SBOM generator
	oaComponents   map[string]int    // row id -> component_count of the generated report
	oaRowDigest    map[string]string // row id -> image digest the attach makes scannable
	oaAttachStatus int               // non-zero: attach answers this status
	oaReturnReport bool              // generate answers with the report itself
	oaReports      []sbomReport
	oaGenerated    []string // row ids
	oaAttached     []string // report ids

	uploads   map[string][]byte // digest -> SBOM sent to …/sbom/upload; nil = a version without it
	busyScans int               // vulnerability scans still to answer 409

	props map[string]map[string]string // artifact (row) id -> properties

	storedScans map[string][]map[string]any // GET …/vuln/scans per repository; nil = endpoint answers 404
	scanLists   int                         // GET …/vuln/scans requests
}

func newFakeOA(t *testing.T) *fakeOA {
	t.Helper()
	f := &fakeOA{t: t, packages: map[string][]map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeOA) serve(rw http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.authSeen = append(f.authSeen, r.Header.Get("Authorization"))
	f.mu.Unlock()

	path := r.URL.Path // already unescaped
	switch {
	case r.Method == http.MethodGet && path == "/api/v1/repositories":
		writeJSON(rw, http.StatusOK, map[string]any{"repositories": f.repos, "total": len(f.repos)})

	case r.Method == http.MethodGet && strings.HasSuffix(path, "/packages"):
		repo := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/repositories/"), "/packages")
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		all := make([]map[string]string, 0, len(f.packages[repo]))
		for _, p := range f.packages[repo] {
			row := map[string]string{"id": "id-" + p["name"] + "@" + p["version"], "format": "npm"}
			for k, v := range p {
				row[k] = v
			}
			if pn := r.URL.Query().Get("package_name"); pn != "" && row["name"] != pn {
				continue
			}
			all = append(all, row)
		}
		start := min((page-1)*limit, len(all))
		end := min(start+limit, len(all))
		writeJSON(rw, http.StatusOK, map[string]any{"packages": all[start:end], "total": len(all)})

	case r.Method == http.MethodGet && strings.HasPrefix(path, "/api/v1/repository/"):
		name := strings.TrimPrefix(path, "/api/v1/repository/")
		t, ok := f.repoTypes[name]
		if !ok {
			http.NotFound(rw, r)
			return
		}
		writeJSON(rw, http.StatusOK, Repository{Name: name, Format: f.repoFormats[name], RepoType: t, UpstreamURL: f.repoUpstream[name]})

	case strings.HasSuffix(path, "/vex/statements") && r.Method == http.MethodGet:
		f.mu.Lock()
		var list []vexStatement
		for _, v := range f.vex[r.URL.Query().Get("artifact_id")] {
			list = append(list, v)
		}
		f.mu.Unlock()
		writeJSON(rw, http.StatusOK, map[string]any{"statements": list})

	case strings.HasSuffix(path, "/vex/statements") && r.Method == http.MethodPut:
		var v vexStatement
		_ = json.NewDecoder(r.Body).Decode(&v)
		if v.Status == "not_affected" && v.Justification == "" {
			http.Error(rw, `{"error":"validation_failed"}`, http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		if f.vex == nil {
			f.vex = map[string]map[string]vexStatement{}
		}
		if f.vex[v.ArtifactID] == nil {
			f.vex[v.ArtifactID] = map[string]vexStatement{}
		}
		f.vex[v.ArtifactID][v.VulnID] = v
		f.vexPuts++
		f.mu.Unlock()
		writeJSON(rw, http.StatusOK, v)

	case strings.Contains(path, "/artifacts/") && strings.Contains(path, "/properties"):
		f.serveProperties(rw, r)

	case r.Method == http.MethodPost && strings.HasSuffix(path, "/sbom/generate"):
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		// Like OpenArtifact: components from the package file plus the
		// artifact's dependencies property.
		count := f.oaComponents[req["artifact_id"]]
		if deps := f.props[req["artifact_id"]]["dependencies"]; deps != "" {
			var entries []map[string]any
			_ = json.Unmarshal([]byte(deps), &entries)
			count += len(entries)
		}
		rep := sbomReport{ID: fmt.Sprintf("rep-%d", len(f.oaReports)+1), ArtifactID: req["artifact_id"], ComponentCount: count, Format: req["format"], CreatedAt: time.Now()}
		f.oaReports = append(f.oaReports, rep)
		f.oaGenerated = append(f.oaGenerated, req["artifact_id"])
		f.mu.Unlock()
		if f.oaReturnReport {
			writeJSON(rw, http.StatusCreated, rep)
			return
		}
		rw.WriteHeader(http.StatusCreated)

	case r.Method == http.MethodPost && strings.HasSuffix(path, "/sbom/upload") && f.uploads != nil:
		digest := r.URL.Query().Get("digest")
		if digest == "" {
			http.Error(rw, `{"code":"validation_failed"}`, http.StatusBadRequest)
			return
		}
		doc, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.uploads[digest] = doc
		f.oaReports = append(f.oaReports, sbomReport{ID: digest, ArtifactID: digest, Format: "cyclonedx"})
		delete(f.noSBOM, digest)
		f.mu.Unlock()
		rw.WriteHeader(http.StatusCreated)

	case r.Method == http.MethodGet && strings.Contains(path, "/sbom/") && strings.HasSuffix(path, "/download"):
		id := strings.TrimSuffix(path[strings.LastIndex(path, "/sbom/")+len("/sbom/"):], "/download")
		f.mu.Lock()
		doc := f.uploads[id]
		f.mu.Unlock()
		_, _ = rw.Write(doc)

	case r.Method == http.MethodGet && strings.HasSuffix(path, "/sbom"):
		f.mu.Lock()
		reports := append([]sbomReport(nil), f.oaReports...)
		f.mu.Unlock()
		writeJSON(rw, http.StatusOK, map[string]any{"reports": reports})

	case r.Method == http.MethodPost && strings.HasSuffix(path, "/attach") && strings.Contains(path, "/sbom/"):
		id := strings.TrimSuffix(path[strings.LastIndex(path, "/sbom/")+len("/sbom/"):], "/attach")
		if f.oaAttachStatus != 0 {
			http.Error(rw, `{"error":"OPENARTIFACT_SECRET_KEY is not set","code":"secret_key_required"}`, f.oaAttachStatus)
			return
		}
		f.mu.Lock()
		f.oaAttached = append(f.oaAttached, id)
		var subject string
		for _, rp := range f.oaReports {
			if rp.ID == id {
				subject = f.oaRowDigest[rp.ArtifactID]
				delete(f.noSBOM, subject)
			}
		}
		f.mu.Unlock()
		writeJSON(rw, http.StatusCreated, map[string]any{"subject": subject, "referrer_digest": "sha256:" + digestB, "created": true, "kind": "sbom"})

	case r.Method == http.MethodPost && strings.HasSuffix(path, "/vuln/scan"):
		repo := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/repositories/"), "/vuln/scan")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		d, _ := body["artifact_id"].(string)
		if body["ecosystem"] == "docker" && (f.noSBOM[d] || f.noSBOMCount[d] > 0) {
			if f.noSBOMCount[d] > 0 {
				f.noSBOMCount[d]--
			}
			f.mu.Unlock()
			rw.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(rw, `{"error":"the image has no SBOM; attach one with cosign (attach sbom or attest) or push it as an OCI referrer","code":"no_sbom"}`)
			return
		}
		if f.busyScans > 0 {
			f.busyScans--
			f.mu.Unlock()
			http.Error(rw, `{"code":"conflict"}`, http.StatusConflict)
			return
		}
		f.bodies = append(f.bodies, body)
		if body["ecosystem"] == "docker" {
			f.scans = append(f.scans, fmt.Sprintf("%s/docker:%s", repo, body["artifact_id"]))
		} else {
			f.scans = append(f.scans, fmt.Sprintf("%s/%s@%s", repo, body["package_name"], body["package_version"]))
		}
		f.mu.Unlock()
		writeJSON(rw, http.StatusOK, map[string]string{"id": "scan-1", "scan_status": "scanning"})

	case r.Method == http.MethodGet && strings.HasSuffix(path, "/vuln/scans") && f.storedScans != nil:
		repo := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/repositories/"), "/vuln/scans")
		f.mu.Lock()
		f.scanLists++
		list := f.storedScans[repo]
		f.mu.Unlock()
		writeJSON(rw, http.StatusOK, map[string]any{"scans": list})

	case r.Method == http.MethodGet && strings.HasSuffix(path, "/vuln/scanners") && f.scannerReady != nil:
		f.mu.Lock()
		f.scannerChecks++
		f.mu.Unlock()
		var list []map[string]any
		for _, name := range knownScanners {
			ready, ok := f.scannerReady[name]
			if !ok {
				continue
			}
			sc := map[string]any{"name": name, "ready": ready, "code": nil, "message": nil}
			if !ready {
				sc["code"] = "scanner_db_unavailable"
				sc["message"] = "download the vulnerability database"
			}
			list = append(list, sc)
		}
		writeJSON(rw, http.StatusOK, map[string]any{"scanners": list})

	default:
		http.NotFound(rw, r)
	}
}

func (f *fakeOA) scanCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.scans)
}

func newTestWorker(baseURL string, mutate ...func(*Config)) *ScannerWorker {
	cfg := Config{
		BaseURL:      baseURL,
		APIToken:     "test-token",
		ScanAllRepos: true,
		ExcludeRepos: map[string]bool{},
		RetryMax:     2,
		RetryDelay:   time.Millisecond,

		SBOMGenerators:  []string{"openartifact", "syft"},
		SBOMPush:        true,
		SBOMScanRetries: 2,
		SBOMScanDelay:   time.Millisecond,
		ScanSlotWait:    time.Second,
		ScanSlotPoll:    time.Millisecond,
	}
	for _, m := range mutate {
		m(&cfg)
	}
	return &ScannerWorker{
		cfg:    cfg,
		client: &http.Client{Timeout: 5 * time.Second},
		queue:  make(chan ScanJob, 100),
	}
}

func drain(q chan ScanJob) []ScanJob {
	var jobs []ScanJob
	for {
		select {
		case j := <-q:
			jobs = append(jobs, j)
		default:
			return jobs
		}
	}
}

// fakeSBOM records calls and "attaches" by clearing the digest from the
// fake OpenArtifact's noSBOM set, like OpenArtifact ingesting on push.
type fakeSBOM struct {
	doc       []byte // SBOM document Generate returns (default: CycloneDX without components)
	mu        sync.Mutex
	oa        *fakeOA
	generated []string
	attached  []string
	genErr    error
}

func (f *fakeSBOM) Generate(_ context.Context, ref string) ([]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.generated = append(f.generated, ref)
	if f.genErr != nil {
		return nil, 0, f.genErr
	}
	if f.doc != nil {
		return f.doc, len(componentsFromSBOM(f.doc)), nil
	}
	return []byte(`{"bomFormat":"CycloneDX"}`), 42, nil
}

func (f *fakeSBOM) Attach(_ context.Context, imageRepo, digest string, _ []byte) (string, error) {
	f.mu.Lock()
	f.attached = append(f.attached, imageRepo+"@"+digest)
	f.mu.Unlock()
	f.oa.mu.Lock()
	delete(f.oa.noSBOM, digest)
	f.oa.mu.Unlock()
	return "sha256:" + digestB, nil // the referrer's digest
}

func sbomWorker(t *testing.T, repoType string) (*ScannerWorker, *fakeOA, *fakeSBOM) {
	t.Helper()
	oa := newFakeOA(t)
	oa.noSBOM = map[string]bool{"sha256:" + digestA: true}
	oa.repoTypes = map[string]string{"your-software-repo": repoType}
	gen := &fakeSBOM{oa: oa}
	w := newTestWorker(oa.srv.URL, func(c *Config) {
		c.GenerateSBOM = true
		c.Registry = "openartifact:8080"
		c.SBOMScanRetries = 3
		c.SBOMScanDelay = time.Millisecond
	})
	w.sbomGen = gen
	return w, oa, gen
}

var imageJob = ScanJob{Repo: "your-software-repo", Name: "your-software-repo/bitbetter/api", Version: "2026.11.0", Ecosystem: "docker", ArtifactID: "sha256:" + digestA}

var npmJob = ScanJob{Repo: "npm", Name: "lodash", Version: "4", Ecosystem: "npm", ArtifactID: "row-1"}

// serveProperties implements GET/PATCH /artifacts/{id}/properties and
// DELETE /artifacts/{id}/properties/{key}, with OpenArtifact's 4096-byte limit.
func (f *fakeOA) serveProperties(rw http.ResponseWriter, r *http.Request) {
	rest := r.URL.Path[strings.Index(r.URL.Path, "/artifacts/")+len("/artifacts/"):]
	id, tail, _ := strings.Cut(rest, "/properties")
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.props == nil {
		f.props = map[string]map[string]string{}
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(rw, http.StatusOK, f.props[id])
	case http.MethodPatch:
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if f.props[id] == nil {
			f.props[id] = map[string]string{}
		}
		for k, v := range in {
			if len(v) > maxPropertyValue {
				http.Error(rw, `{"error":"bad_request"}`, http.StatusBadRequest)
				return
			}
			f.props[id][k] = v
		}
		rw.WriteHeader(http.StatusOK)
	case http.MethodDelete:
		delete(f.props[id], strings.TrimPrefix(tail, "/"))
		rw.WriteHeader(http.StatusNoContent)
	default:
		rw.WriteHeader(http.StatusMethodNotAllowed)
	}
}
