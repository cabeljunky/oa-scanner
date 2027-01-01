package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/robfig/cron/v3"
)

type Config struct {
	BaseURL       string
	APIToken      string
	ScanAllRepos  bool
	TargetRepo    string
	ExcludeRepos  map[string]bool
	WebhookSecret string
	TriggerToken  string
	ListenAddr    string
	ScanCron      string
	CronEnabled   bool // OA_SCAN_CRON_ENABLED: false switches the periodic scan off
	ScanOnStartup bool
	RetryMax      int
	RetryDelay    time.Duration
	Debug         bool
	Scanners      []string // OA_SCANNERS; empty = server default (osv)
	ScanLicenses  bool     // OA_SCAN_LICENSES: also scan the licenses packages declare

	ScanChartImages bool // OA_SCAN_CHART_IMAGES: scan the images Helm charts deploy
	ScanChartConfig bool // OA_SCAN_CHART_CONFIG: check the settings of Helm charts (needs OpenArtifact support)

	GenerateSBOM         bool          // OA_GENERATE_SBOM: create + attach SBOMs for images without one
	Registry             string        // OA_REGISTRY: registry host[:port], default host of OA_URL
	RegistryInsecure     bool          // OA_REGISTRY_INSECURE: plain HTTP, default true for http:// OA_URL
	SBOMScanRetries      int           // scan attempts after attaching an SBOM
	SBOMScanDelay        time.Duration // wait between those attempts
	SBOMGenerators       []string      // OA_SBOM_GENERATORS: order of SBOM generators (openartifact, syft)
	ScanSlotWait         time.Duration // OA_SCAN_SLOT_WAIT: how long to wait for a free scan slot on HTTP 429
	SBOMPush             bool          // OA_SBOM_PUSH: push SBOMs as OCI referrers when OpenArtifact's SBOM function can't take them
	ProxySBOMRepo        string        // OA_PROXY_SBOM_REPO: hosted docker repo for the SBOMs and scans of proxied images when OpenArtifact has no SBOM upload
	BuildKitAttestations bool          // OA_SBOM_BUILDKIT: publish BuildKit SBOM/provenance attestations as OCI referrers
	ScanSlotPoll         time.Duration // interval between scan attempts while waiting for a slot
	Platforms            []v1.Platform // OA_PLATFORMS: platforms of multi-platform images to scan; nil = all

	OriginSync    bool              // OA_ORIGIN_SYNC: sync SBOM/signatures/attestations/VEX from the image origin
	Origins       map[string]string // OA_ORIGINS: hosted repo -> origin registry prefix
	OriginBackoff time.Duration     // OA_ORIGIN_BACKOFF: pause of origin checks at a rate-limited registry

	VerifySignatures bool             // OA_VERIFY_SIGNATURES: import only verified origin attachments
	TrustKeys        []trustKeySource // OA_TRUST_KEYS: origin prefix -> public key file/URL
	ImportUnsigned   bool             // OA_IMPORT_UNSIGNED: also import unsigned SBOMs / attestations
}

type Repository struct {
	Name        string `json:"name"`
	Format      string `json:"format"`
	RepoType    string `json:"repo_type"`
	UpstreamURL string `json:"upstream_url,omitempty"`
}

type WebhookPayload struct {
	Event      string `json:"event"`
	Repository string `json:"repository"`
	Artifact   struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"artifact"`
	Package struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"package"`
}

type ScannerWorker struct {
	cfg      Config
	client   *http.Client
	queue    chan ScanJob
	sweeping atomic.Bool // true while a full/repo sweep is enqueueing jobs

	// denied holds repositories for which OpenArtifact rejected a scan with
	// 401/403 (repo name -> expiry time). Jobs for these repos are skipped
	// until the entry expires or a new sweep starts, so a missing permission
	// produces one clear error instead of one per package.
	denied sync.Map

	scanners scannerStatus // readiness of trivy/grype on the OpenArtifact server

	sbomGen       SBOMGenerator // nil unless OA_GENERATE_SBOM=true
	sbomDone      sbomState     // manifest digests that already got an SBOM this run
	sbomUpload    uploadSupport // whether OpenArtifact can store an uploaded SBOM
	originDone    sbomState     // repo|digest pairs already synced from their origin this run
	repoInfo      sync.Map      // repository name -> Repository (type, upstream_url)
	trust         *trustStore   // trusted keys for origin signature verification
	warned        sync.Map      // warnOnce keys
	chartRefs     sync.Map      // repository|row id -> images of a chart
	imageRepos    imageRepos    // docker repositories the images of charts are looked for in
	noChartConfig atomic.Bool   // OpenArtifact refused to check a chart's configuration in this sweep
	scanned       sbomState     // docker repo|digest scanned in the current sweep
	oaSBOMDone    sbomState     // listing rows OpenArtifact already generated an SBOM for this run
	originPause   sync.Map      // origin registry host -> paused until (rate limit)
	cachedIDs     sync.Map      // repo|row id of a cached deb or rpm -> packageID from its header
	history       scanHistory   // stored scans per repository, read by the startup sweep
}

// scannerStatus caches GET /vuln/scanners so not every scan asks the server.
type scannerStatus struct {
	mu        sync.Mutex
	checkedAt time.Time
	ready     map[string]bool // nil = unknown, treat every scanner as ready
}

// scannerCheckTTL is how long a readiness check is reused. A new sweep always re-checks.
const scannerCheckTTL = 5 * time.Minute

// knownScanners are the vulnerability scanners OpenArtifact can run.
var knownScanners = []string{"osv", "trivy", "grype"}

// scannerSupport lists the ecosystems each scanner covers (OpenArtifact
// scanning guide). For docker, every scanner works on the image's SBOM.
var scannerSupport = func() map[string]map[string]bool {
	set := func(items ...string) map[string]bool {
		m := map[string]bool{}
		for _, i := range items {
			m[i] = true
		}
		return m
	}
	common := []string{"apk", "cargo", "composer", "go", "maven", "npm", "nuget", "pub", "pypi", "rubygems", "deb", "rpm", "docker"}
	return map[string]map[string]bool{
		"osv":   set(append([]string{"cran"}, common...)...),
		"trivy": set(common...),
		"grype": set(common...),
	}
}()

// deniedTTL is how long a repository stays skipped after a 401/403.
const deniedTTL = 5 * time.Minute

// ScanJob is one vulnerability scan to request from OpenArtifact.
//
// Jobs from a repository sweep are fully resolved (Ecosystem and ArtifactID
// set). Jobs from webhooks only carry Repo/Name/Version and are resolved
// against the package listing by the worker before the scan is requested.
type ScanJob struct {
	Repo         string
	Name         string // package name; for docker the image name
	Version      string // package version; for docker the tag or digest
	Ecosystem    string // OpenArtifact ecosystem, e.g. npm, maven, docker
	ArtifactID   string // package listing row id; for docker the manifest digest
	Platform     string // docker: os/arch of one platform of a multi-platform image
	Index        string // docker: digest of the index the platform belongs to
	RowID        string // package listing row id (used by OpenArtifact's SBOM generator)
	ImagePath    string // docker: image path inside the repository as the registry knows it (default Name)
	ImageMissing bool   // docker: the image could not be found in the OpenArtifact registry
	UploadSBOM   bool   // docker, proxy repository: the SBOM is uploaded to OpenArtifact
	StoreRepo    string // docker, proxy repository: hosted repository that gets the SBOM and the scan instead
	SBOMAttached bool   // docker: an SBOM was just attached (e.g. from BuildKit); wait for its ingestion on 422
	Cached       bool   // a cached file of a proxy repository; Name and Version come from its path
	Branch       string // apk: Alpine branch of the package, e.g. v3.20; its advisories are per release
	File         string // cached deb: name@version of the package, when it is looked up as its source package
	Chart        bool   // a Helm chart: its images and configuration are scanned (scanChart)
	License      bool   // a license scan instead of a vulnerability scan
	SkipIfFresh  bool   // startup sweep: skip when scanned after the last scheduled scan (recentlyScanned)
}

// imagePath is the image name inside the repository, as used in the registry.
func (j ScanJob) imagePath() string {
	if j.ImagePath != "" {
		return j.ImagePath
	}
	return j.Name
}

func (j ScanJob) String() string {
	// Hosted repositories list images with the repository as the first path
	// element ("your-software-repo/ahdapa"); don't print it twice.
	s := j.Name
	if !strings.HasPrefix(s, j.Repo+"/") {
		s = j.Repo + "/" + s
	}
	if j.Version != "" {
		s += "@" + j.Version
	}
	if j.Platform != "" {
		s += " [" + j.Platform + "]"
	}
	if j.Branch != "" && !strings.HasPrefix(j.Name, j.Branch+"/") { // hosted names start with the branch
		s += " [" + j.Branch + "]"
	}
	if j.File != "" {
		return j.Repo + "/" + j.File + " (source package " + j.Name + "@" + j.Version + ")"
	}
	return s
}

func (j ScanJob) resolved() bool { return j.Ecosystem != "" && j.ArtifactID != "" }

// PackageRow is one row (file) of GET /api/v1/repositories/{name}/packages.
type PackageRow struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Format   string `json:"format"`
	SHA256   string `json:"sha256"`
	Filename string `json:"filename"`
}

// scannableEcosystems are the package formats OpenArtifact's vulnerability
// scanners understand (osv; trivy and grype support a subset). Docker images
// are scanned separately from their SBOM by manifest digest.
var scannableEcosystems = map[string]bool{
	"apk": true, "cargo": true, "composer": true, "cran": true, "deb": true,
	"go": true, "maven": true, "npm": true, "nuget": true, "pub": true,
	"pypi": true, "rpm": true, "rubygems": true,
}

func main() {
	args := os.Args[1:]
	cfgPath := configPath(args)
	healthcheck := len(args) > 0 && args[0] == "-healthcheck"

	// A missing or invalid config file is reported, not fatal: the scanner
	// starts on environment variables and defaults, and the watcher restarts
	// it once the file exists and is valid.
	var cfgData []byte // nil: file not loaded
	cfgProblem := ""
	if cfgPath != "" {
		values, data, err := loadConfigFile(cfgPath)
		switch {
		case os.IsNotExist(err):
			cfgProblem = "does not exist"
		case err != nil:
			cfgProblem = err.Error()
			cfgData = data // invalid content (nil if unreadable): only a change reloads it
		default:
			fileValues, cfgData = values, data
		}
	}

	if healthcheck {
		runHealthcheck(getEnv("LISTEN_ADDR", ":9090"))
	}

	cfg, err := buildConfig(defaultSource(), args)
	if err != nil && fileValues != nil {
		// The file parses but holds an invalid value (e.g. a bad cron).
		cfgProblem = err.Error()
		fileValues = nil
		cfg, err = buildConfig(defaultSource(), args)
	}
	if err != nil {
		logFatal("%v", err)
	}
	if cfg.Debug {
		log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	}
	switch {
	case cfgPath == "":
		logInfo("No config file (OA_CONFIG / -config not set); using environment variables and defaults")
	case cfgProblem != "":
		logError("Config file %s NOT loaded: %s. Running on environment variables and defaults; it is loaded automatically once it exists and is valid", cfgPath, cfgProblem)
	default:
		logInfo("Config file %s loaded (%d settings); it takes precedence over environment variables", cfgPath, len(fileValues))
		if shadowed := shadowedKeys(fileValues); len(shadowed) > 0 {
			logWarn("Environment variables overridden by the config file: %s", strings.Join(shadowed, ", "))
		}
	}

	if cfg.APIToken == "" {
		logWarn("OA_TOKEN is empty; API requests may fail with 401 Unauthorized")
	}
	if cfg.TriggerToken == "" {
		logWarn("OA_TRIGGER_TOKEN is empty; POST /scan is unauthenticated")
	}

	worker := &ScannerWorker{
		cfg:    cfg,
		client: &http.Client{Timeout: 30 * time.Second},
		queue:  make(chan ScanJob, 2000),
	}
	if cfg.GenerateSBOM {
		worker.sbomGen = newSyftGenerator(cfg)
	}
	worker.trust = &trustStore{sources: cfg.TrustKeys, client: worker.client}
	if cfg.OriginSync && cfg.VerifySignatures && len(cfg.TrustKeys) == 0 {
		logWarn("OA_ORIGIN_SYNC is on but OA_TRUST_KEYS is empty: no origin attachment can be verified, so nothing will be imported")
	}
	worker.logConfig()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var restart atomic.Bool
	if cfgPath != "" {
		watchConfigFile(ctx, cfgPath, cfgData, args, func() {
			restart.Store(true)
			stop()
		})
		logInfo("Watching config file %s for changes", cfgPath)
	}

	go worker.runWorker(ctx)
	go worker.runScheduler(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("/webhook", worker.handleWebhook)
	mux.HandleFunc("/scan", worker.handleScanTrigger(ctx))
	mux.HandleFunc("/healthz", func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write([]byte("ok"))
	})

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	cronDesc := strconv.Quote(cfg.ScanCron)
	if cronDisabled(cfg) {
		cronDesc = "off"
	}
	go func() {
		if cfg.ScanAllRepos {
			logInfo("Listening on %s (mode=all-repos, cron=%s, startup_scan=%v, retries=%d)", cfg.ListenAddr, cronDesc, cfg.ScanOnStartup, cfg.RetryMax)
		} else {
			logInfo("Listening on %s (mode=single-repo, repo=%s, cron=%s, startup_scan=%v, retries=%d)", cfg.ListenAddr, cfg.TargetRepo, cronDesc, cfg.ScanOnStartup, cfg.RetryMax)
		}
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logFatal("HTTP server error: %v", err)
		}
	}()

	<-ctx.Done()
	logInfo("Shutting down gracefully...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logError("HTTP server shutdown error: %v", err)
	}
	if restart.Load() {
		reexec()
	}
}

// reexec replaces the process with a fresh copy of itself, so a changed
// config file starts with clean state (queue, caches, scheduler). The PID
// stays the same, so a container or supervisor does not notice.
func reexec() {
	exe, err := os.Executable()
	if err != nil {
		logFatal("Restart failed: %v", err)
	}
	logInfo("Restarting %s", exe)
	if err := syscall.Exec(exe, os.Args, os.Environ()); err != nil {
		logFatal("Restart failed: %v", err)
	}
}

func runHealthcheck(listenAddr string) {
	port := listenAddr
	if strings.HasPrefix(port, ":") {
		port = "127.0.0.1" + port
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + port + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		os.Exit(1)
	}
	os.Exit(0)
}

func (w *ScannerWorker) runScheduler(ctx context.Context) {
	if w.cfg.ScanOnStartup {
		w.debugf("scheduler: running startup scan")
		w.runStartupScan(ctx)
	} else {
		w.debugf("scheduler: startup scan disabled (OA_SCAN_ON_STARTUP=false)")
	}

	if cronDisabled(w.cfg) {
		logInfo("Periodic cron scans disabled; scans run only on startup, webhooks and POST /scan")
		return
	}

	c := cron.New(cron.WithChain(cron.SkipIfStillRunning(cron.DefaultLogger)))

	var entryID cron.EntryID
	entryID, err := c.AddFunc(w.cfg.ScanCron, func() {
		logInfo("Starting scheduled cron scan (%s)", w.cfg.ScanCron)
		w.runFullScan(ctx)
		w.debugf("scheduler: next scan at %s", c.Entry(entryID).Next.Format(time.RFC3339))
	})
	if err != nil {
		logFatal("Invalid OA_SCAN_CRON expression %q: %v", w.cfg.ScanCron, err)
	}

	c.Start()
	defer func() {
		stopCtx := c.Stop()
		<-stopCtx.Done()
	}()

	entry := c.Entry(entryID)
	logInfo("Cron scheduler active (%q) — next scan scheduled at %s", w.cfg.ScanCron, entry.Next.Format(time.RFC3339))

	<-ctx.Done()
}

// tryStartSweep atomically claims the sweep slot. Only one sweep (scheduled,
// startup or manual) may run at a time. Callers that get true must call
// endSweep when done.
func (w *ScannerWorker) tryStartSweep() bool { return w.sweeping.CompareAndSwap(false, true) }
func (w *ScannerWorker) endSweep()           { w.sweeping.Store(false) }

// runFullScan sweeps all (or the single configured) repositories. It returns
// false without doing anything if another sweep is already in progress.
func (w *ScannerWorker) runFullScan(ctx context.Context) bool {
	if !w.tryStartSweep() {
		logWarn("Full scan requested but a sweep is already running; skipping")
		return false
	}
	defer w.endSweep()
	w.fullSweep(ctx)
	return true
}

// runStartupScan is the sweep at startup. Unlike scheduled and manual sweeps
// it skips the artifacts OpenArtifact scanned after the last scheduled scan,
// so a restart does not scan every image again (recentlyScanned).
func (w *ScannerWorker) runStartupScan(ctx context.Context) bool {
	if !w.tryStartSweep() {
		logWarn("Startup scan requested but a sweep is already running; skipping")
		return false
	}
	defer w.endSweep()
	if !cronDisabled(w.cfg) {
		logInfo("Startup scan: artifacts scanned after the last scheduled scan (%s) are skipped", w.cfg.ScanCron)
	}
	w.sweep(ctx, true)
	return true
}

// fullSweep does the actual sweep. The caller must hold the sweep slot.
func (w *ScannerWorker) fullSweep(ctx context.Context) { w.sweep(ctx, false) }

// sweep queues every artifact of all (or the single configured) repositories.
// skipFresh marks the jobs of the startup sweep (ScanJob.SkipIfFresh).
func (w *ScannerWorker) sweep(ctx context.Context, skipFresh bool) {
	w.noChartConfig.Store(false) // OpenArtifact may have been upgraded
	w.denied.Clear()             // give previously denied repos a fresh chance (permissions may have been fixed)
	w.scanned.reset()
	w.sbomUpload.reset()
	w.history.reset()
	w.scanners.invalidate()
	started := time.Now()
	w.debugf("sweep: start (mode=%s)", map[bool]string{true: "all-repos", false: "single-repo"}[w.cfg.ScanAllRepos])
	defer func() {
		w.debugf("sweep: finished in %s (queue depth %d/%d)", time.Since(started), len(w.queue), cap(w.queue))
	}()

	if !w.cfg.ScanAllRepos {
		logInfo("Scanning single configured repository: %s", w.cfg.TargetRepo)
		w.queueRepo(ctx, w.cfg.TargetRepo, skipFresh)
		return
	}

	repos, err := w.listRepositories(ctx)
	if err != nil {
		logError("Failed to list repositories: %v", err)
		return
	}

	scannedCount := 0
	types := map[string]int{}
	for _, repo := range repos {
		if repo.RepoType != "" {
			w.repoInfo.Store(repo.Name, repo)
		}
		if ctx.Err() != nil {
			return
		}
		if strings.EqualFold(repo.RepoType, "group") {
			w.debugf("sweep: skip %q (group repository)", repo.Name)
			continue
		}
		if w.cfg.ExcludeRepos[repo.Name] {
			w.debugf("sweep: skip %q (excluded by OA_EXCLUDE_REPOS)", repo.Name)
			continue
		}
		w.debugf("sweep: enqueue repository %q (format=%s, type=%s)", repo.Name, repo.Format, repo.RepoType)

		w.queueRepo(ctx, repo.Name, skipFresh)
		scannedCount++
		types[strings.ToLower(repo.RepoType)]++
	}
	logInfo("Completed repository discovery sweep (%d repositories queued: %d hosted, %d proxy)", scannedCount, scannedCount-types["proxy"], types["proxy"])
}

func (w *ScannerWorker) listRepositories(ctx context.Context) ([]Repository, error) {
	var allRepos []Repository
	page := 1
	limit := 100

	for {
		reqURL := fmt.Sprintf("%s/api/v1/repositories?page=%d&limit=%d", w.cfg.BaseURL, page, limit)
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

		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}

		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GET /api/v1/repositories returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		w.debugf("repos: page %d response %d bytes", page, len(body))

		var wrapped struct {
			Repositories []Repository `json:"repositories"`
			Items        []Repository `json:"items"`
			Total        int          `json:"total"`
		}
		if err := json.Unmarshal(body, &wrapped); err == nil && (len(wrapped.Repositories) > 0 || wrapped.Total > 0 || len(wrapped.Items) > 0) {
			batch := wrapped.Repositories
			if len(batch) == 0 {
				batch = wrapped.Items
			}
			allRepos = append(allRepos, batch...)
			w.debugf("repos: page %d -> %d repositories (running total %d, server total %d)", page, len(batch), len(allRepos), wrapped.Total)
			if len(batch) < limit || (wrapped.Total > 0 && len(allRepos) >= wrapped.Total) {
				break
			}
			page++
			continue
		}

		var direct []Repository
		if err := json.Unmarshal(body, &direct); err != nil {
			return nil, fmt.Errorf("decode repositories response: %w", err)
		}
		allRepos = append(allRepos, direct...)
		w.debugf("repos: unpaginated array response -> %d repositories", len(direct))
		break
	}

	w.debugf("repos: discovered %d repositories", len(allRepos))
	return allRepos, nil
}

// skipExamples is how many skipped rows per reason and repository are logged
// one by one at debug level; the rest only show up in the summary count.
const skipExamples = 3

func (w *ScannerWorker) enqueueRepo(ctx context.Context, repo string) { w.queueRepo(ctx, repo, false) }

// queueRepo queues a scan of every scannable artifact of repo. skipFresh marks
// the jobs of the startup sweep (ScanJob.SkipIfFresh).
func (w *ScannerWorker) queueRepo(ctx context.Context, repo string, skipFresh bool) {
	queued, licenses := 0, 0
	skipped := map[string]int{}
	seen := map[string]bool{} // one scan per artifact, even when it has several files

	err := w.listPackages(ctx, repo, nil, func(rows []PackageRow) bool {
		for _, row := range rows {
			if w.cfg.ScanLicenses {
				job, reason := licenseJobFor(repo, row)
				key := "license|" + job.Name + "@" + job.Version
				if reason != "" {
					w.debugf("[%s] no license scan of %s: %s", repo, row.Name, reason)
				} else if !seen[key] {
					seen[key] = true
					job.SkipIfFresh = skipFresh
					select {
					case w.queue <- job:
						licenses++
					case <-ctx.Done():
						return false
					}
				}
			}

			job, reason := w.jobFor(repo, row)
			if reason != "" {
				skipped[reason]++
				switch n := skipped[reason]; {
				case n <= skipExamples:
					w.debugf("[%s] skip %s@%s (format=%s): %s", repo, row.Name, row.Version, row.Format, reason)
				case n == skipExamples+1:
					w.debugf("[%s] further rows skipped for %q are only counted (total in the summary below)", repo, reason)
				}
				continue
			}
			key := job.Ecosystem + "|" + job.ArtifactID
			if job.Ecosystem != "docker" {
				key = job.Ecosystem + "|" + job.Branch + "|" + job.Name + "@" + job.Version
			}
			if seen[key] {
				w.debugf("[%s] skip %s (already queued, file %s)", repo, job, row.Filename)
				continue
			}
			seen[key] = true
			job.SkipIfFresh = skipFresh

			select {
			case w.queue <- job:
				queued++
				w.debugf("[%s] queued %s (ecosystem=%s, artifact_id=%s, queue depth %d/%d)", repo, job, job.Ecosystem, job.ArtifactID, len(w.queue), cap(w.queue))
			case <-ctx.Done():
				return false
			}
		}
		return true
	})
	if err != nil {
		logError("[%s] %v", repo, err)
		return
	}

	if w.cfg.ScanLicenses {
		logInfo("[%s] Queued %d license scans", repo, licenses)
	}
	if len(skipped) == 0 {
		logInfo("[%s] Queued %d scans", repo, queued)
		return
	}
	reasons := make([]string, 0, len(skipped))
	for r, n := range skipped {
		reasons = append(reasons, fmt.Sprintf("%d %s", n, r))
	}
	sort.Strings(reasons)
	logInfo("[%s] Queued %d scans, skipped %s", repo, queued, strings.Join(reasons, "; "))
}

// listPackages pages through the package listing of repo and calls fn for
// each page until fn returns false or the listing ends.
func (w *ScannerWorker) listPackages(ctx context.Context, repo string, filter url.Values, fn func([]PackageRow) bool) error {
	const limit = 100
	for page := 1; ; page++ {
		q := url.Values{}
		for k, v := range filter {
			q[k] = v
		}
		q.Set("page", strconv.Itoa(page))
		q.Set("limit", strconv.Itoa(limit))
		reqURL := fmt.Sprintf("%s/api/v1/repositories/%s/packages?%s", w.cfg.BaseURL, url.PathEscape(repo), q.Encode())

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return fmt.Errorf("build packages request: %w", err)
		}
		if w.cfg.APIToken != "" {
			req.Header.Set("Authorization", "Bearer "+w.cfg.APIToken)
		}

		resp, err := w.doWithRetry(ctx, req)
		if err != nil {
			return fmt.Errorf("packages fetch failed: %w", err)
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return fmt.Errorf("read packages response: %w", readErr)
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("packages endpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}

		var result struct {
			Packages []PackageRow `json:"packages"`
			Total    int          `json:"total"`
			HasMore  *bool        `json:"has_more"`
		}
		if err := json.Unmarshal(body, &result); err != nil {
			return fmt.Errorf("decode packages response: %w", err)
		}
		w.debugf("[%s] packages page %d -> %d rows (server total %d)", repo, page, len(result.Packages), result.Total)

		if !fn(result.Packages) || ctx.Err() != nil {
			return ctx.Err()
		}

		more := len(result.Packages) == limit
		if result.HasMore != nil {
			more = *result.HasMore
		}
		if !more {
			return nil
		}
	}
}

// scanJobFor maps a package listing row to a scan request. It returns a
// non-empty reason when the row cannot be scanned.
func scanJobFor(repo string, row PackageRow) (ScanJob, string) {
	format := strings.ToLower(row.Format)

	if format == "docker" {
		name, ref := row.Name, row.Version
		if strings.Contains(name, "/blobs/") {
			return ScanJob{}, "docker layer blobs (the image is scanned via its manifest)"
		}
		if i := strings.Index(name, "/manifests/"); i >= 0 {
			name, ref = name[:i], name[i+len("/manifests/"):]
		}
		if isAttachmentTag(ref) {
			return ScanJob{}, "signature, attestation and SBOM tags (sha256-<hex>.sig/.att/.sbom belong to an image, they are not images)"
		}
		var digest string
		switch {
		case strings.HasPrefix(ref, "sha256:"):
			digest = ref
		case isSHA256Hex(row.SHA256):
			digest = "sha256:" + strings.ToLower(row.SHA256)
		default:
			return ScanJob{}, "docker rows without a manifest digest"
		}
		return ScanJob{Repo: repo, Name: name, Version: ref, Ecosystem: "docker", ArtifactID: digest, RowID: row.ID}, ""
	}

	if !scannableEcosystems[format] {
		return ScanJob{}, fmt.Sprintf("%s packages (format not supported by the vulnerability scanners)", format)
	}
	branch, release := "", true
	if format == "apk" {
		branch, release = alpineBranch(row.Name)
	}
	cached := false
	if row.Version == "" {
		// A cached file of a proxy repository: its name is the upstream path.
		name, version, ok := cachedPackage(format, row.Name)
		if !ok {
			return ScanJob{}, "files without a package version (proxy indexes and metadata)"
		}
		row.Name, row.Version = name, version
		cached = true
	}
	if row.Name == "" {
		return ScanJob{}, "rows without a name"
	}
	if !release {
		return ScanJob{}, "apk packages outside an Alpine release (advisories exist per release, not for edge)"
	}
	if format == "composer" && composerBranch(row.Version) {
		return ScanJob{}, "Composer branches (advisories cover releases only)"
	}
	artifactID := row.ID
	if artifactID == "" {
		artifactID = row.Name + "@" + row.Version
	}
	return ScanJob{Repo: repo, Name: row.Name, Version: row.Version, Ecosystem: format, ArtifactID: artifactID, Cached: cached, Branch: branch}, ""
}

// attachmentTagRe matches the cosign tags that hold an image's signatures,
// attestations and SBOMs: sha256-<hex>.sig, .att and .sbom.
var attachmentTagRe = regexp.MustCompile(`^sha256-[0-9a-fA-F]{64}\.(sig|att|sbom)$`)

func isAttachmentTag(tag string) bool { return attachmentTagRe.MatchString(tag) }

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

var errNotListed = errors.New("package not found in repository listing")

// resolveJob fills in Ecosystem and ArtifactID for a webhook job by looking
// the package up in the repository's package listing. jobFor maps a row to the
// job: scanJobFor or licenseJobFor.
func (w *ScannerWorker) resolveJob(ctx context.Context, job ScanJob, jobFor func(string, PackageRow) (ScanJob, string)) (ScanJob, error) {
	var found ScanJob
	var lastReason string
	err := w.listPackages(ctx, job.Repo, url.Values{"package_name": {job.Name}}, func(rows []PackageRow) bool {
		for _, row := range rows {
			if job.Version != "" && row.Version != job.Version {
				continue
			}
			resolved, reason := jobFor(job.Repo, row)
			if reason != "" {
				lastReason = reason
				continue
			}
			found = resolved
			return false
		}
		return true
	})
	if err != nil {
		return job, err
	}
	if !found.resolved() {
		if lastReason != "" {
			return job, fmt.Errorf("not scannable: %s", lastReason)
		}
		return job, errNotListed
	}
	return found, nil
}

func (w *ScannerWorker) handleWebhook(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		w.debugf("webhook: failed to read body from %s: %v", r.RemoteAddr, err)
		http.Error(rw, "bad request", http.StatusBadRequest)
		return
	}
	w.debugf("webhook: received %d bytes from %s", len(body), r.RemoteAddr)

	sigHeader := r.Header.Get("X-Hub-Signature-256")
	if sigHeader == "" {
		sigHeader = r.Header.Get("X-OpenArtifact-Signature")
	}
	if w.cfg.WebhookSecret != "" {
		if !verifyHMAC(body, sigHeader, w.cfg.WebhookSecret) {
			w.debugf("webhook: signature check FAILED (header present=%v)", sigHeader != "")
			http.Error(rw, "invalid signature", http.StatusUnauthorized)
			return
		}
		w.debugf("webhook: signature verified")
	} else {
		w.debugf("webhook: signature check skipped (OA_WEBHOOK_SECRET not set)")
	}

	var payload WebhookPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		w.debugf("webhook: invalid JSON: %v", err)
		http.Error(rw, "invalid json", http.StatusBadRequest)
		return
	}
	w.debugf("webhook: event=%q repository=%q artifact=%s@%s package=%s@%s", payload.Event, payload.Repository,
		payload.Artifact.Name, payload.Artifact.Version, payload.Package.Name, payload.Package.Version)

	rw.WriteHeader(http.StatusAccepted)

	pkgName := payload.Artifact.Name
	pkgVersion := payload.Artifact.Version
	if pkgName == "" {
		pkgName = payload.Package.Name
		pkgVersion = payload.Package.Version
	}

	if pkgName == "" {
		logInfo("Received webhook event=%q with no package name (e.g. test ping)", payload.Event)
		return
	}

	if strings.HasPrefix(pkgVersion, "sha256:") && ownPushes.has(pkgVersion) {
		// An SBOM or attestation referrer oa-scanner just pushed itself.
		w.debugf("webhook: ignored %s@%s (referrer pushed by oa-scanner)", pkgName, pkgVersion)
		return
	}

	if isAttachmentTag(pkgVersion) {
		// Pushed SBOM/signature tags (also our own) are not images.
		w.debugf("webhook: ignored %s@%s (signature, attestation or SBOM tag)", pkgName, pkgVersion)
		return
	}

	repo := payload.Repository
	if repo == "" && !w.cfg.ScanAllRepos {
		repo = w.cfg.TargetRepo
	}
	if repo == "" {
		w.debugf("webhook: ignored %s@%s (no repository in payload)", pkgName, pkgVersion)
		return
	}

	if !w.cfg.ScanAllRepos && repo != w.cfg.TargetRepo {
		logInfo("Ignored webhook for %s (worker locked to single repo %s)", repo, w.cfg.TargetRepo)
		return
	}
	if w.cfg.ScanAllRepos && w.cfg.ExcludeRepos[repo] {
		w.debugf("webhook: ignored %s/%s@%s (excluded by OA_EXCLUDE_REPOS)", repo, pkgName, pkgVersion)
		return
	}

	jobs := []ScanJob{{Repo: repo, Name: pkgName, Version: pkgVersion}}
	if w.cfg.ScanLicenses {
		jobs = append(jobs, ScanJob{Repo: repo, Name: pkgName, Version: pkgVersion, License: true})
	}
	for _, job := range jobs {
		kind := "package"
		if job.License {
			kind = "license scan of"
		}
		select {
		case w.queue <- job:
			logInfo("Queued incoming webhook %s %s/%s@%s", kind, repo, pkgName, pkgVersion)
		default:
			logWarn("scan queue full, dropped webhook job for %s %s/%s@%s", kind, repo, pkgName, pkgVersion)
		}
	}
}

// handleScanTrigger serves POST /scan for on-demand scans.
//
//	POST /scan            -> sweep all repositories (or the single configured repo)
//	POST /scan?repo=NAME  -> sweep only repository NAME
//
// Authenticate with "Authorization: Bearer $OA_TRIGGER_TOKEN" when configured.
// The sweep runs in the background; the handler responds 202 immediately,
// or 409 if another sweep is already running.
func (w *ScannerWorker) handleScanTrigger(appCtx context.Context) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		w.debugf("trigger: %s %s from %s", r.Method, r.URL.RequestURI(), r.RemoteAddr)
		if r.Method != http.MethodPost {
			w.debugf("trigger: rejected, method %s not allowed", r.Method)
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if w.cfg.TriggerToken != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !hmac.Equal([]byte(got), []byte(w.cfg.TriggerToken)) {
				w.debugf("trigger: rejected, invalid or missing bearer token (header present=%v)", r.Header.Get("Authorization") != "")
				http.Error(rw, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.debugf("trigger: bearer token accepted")
		}

		repo := strings.TrimSpace(r.URL.Query().Get("repo"))
		if repo != "" && !w.cfg.ScanAllRepos && repo != w.cfg.TargetRepo {
			w.debugf("trigger: rejected, repo %q not allowed in single-repo mode", repo)
			http.Error(rw, fmt.Sprintf("worker is locked to repository %q", w.cfg.TargetRepo), http.StatusBadRequest)
			return
		}

		// Claim the sweep slot *before* responding, so two concurrent requests
		// cannot both be accepted.
		if !w.tryStartSweep() {
			w.debugf("trigger: rejected, a sweep is already running")
			http.Error(rw, "a scan is already running", http.StatusConflict)
			return
		}

		resp := map[string]string{"status": "accepted", "scope": "all"}
		if repo == "" {
			logInfo("Manual full scan requested by %s", r.RemoteAddr)
		} else {
			logInfo("Manual scan of repository %s requested by %s", repo, r.RemoteAddr)
			resp["scope"], resp["repo"] = "repo", repo
		}

		// Use the application context: the sweep must outlive the request.
		go func() {
			defer w.endSweep()
			if repo == "" {
				w.fullSweep(appCtx)
			} else {
				w.denied.Delete(repo)
				w.scanned.reset()
				w.sbomUpload.reset()
				w.enqueueRepo(appCtx, repo)
			}
		}()
		writeJSON(rw, http.StatusAccepted, resp)
	}
}

func writeJSON(rw http.ResponseWriter, status int, v any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(v)
}

func (w *ScannerWorker) runWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-w.queue:
			if w.isDenied(job.Repo) {
				w.debugf("worker: skip %s (scan permission denied for repository %q earlier)", job, job.Repo)
				continue
			}
			w.debugf("worker: picked %s (remaining in queue %d)", job, len(w.queue))
			started := time.Now()
			w.triggerScan(ctx, job)
			w.debugf("worker: done %s in %s", job, time.Since(started))
		}
	}
}

func (w *ScannerWorker) triggerScan(ctx context.Context, job ScanJob) {
	if job.License {
		w.scanLicense(ctx, job)
		return
	}
	if !job.resolved() {
		resolved, err := w.resolveJob(ctx, job, w.jobFor)
		if err != nil {
			if errors.Is(err, errNotListed) && strings.HasPrefix(job.Version, "sha256:") {
				// Pushed by digest and not listed on its own: a platform or
				// BuildKit attestation manifest of an index, or a referrer.
				// It is handled with the tag that holds it.
				w.debugf("scan: %s is not in the package listing (a manifest inside an index or a referrer); it is handled with its image", job)
				return
			}
			logWarn("Scan skipped for %s: %v", job, err)
			return
		}
		w.debugf("scan: resolved %s -> ecosystem=%s artifact_id=%s", job, resolved.Ecosystem, resolved.ArtifactID)
		job = resolved
	}

	if job.Chart {
		w.scanChart(ctx, job)
		return
	}

	if job.Ecosystem == "docker" {
		job = w.withSBOMStore(ctx, job)
	}

	// For a multi-platform image this is the index, whose scan comes last:
	// a recent one means all its platforms were scanned too.
	if w.recentlyScanned(ctx, job) {
		return
	}

	if job.Ecosystem == "docker" {
		w.scanImage(ctx, job) // expands multi-platform images
		return
	}

	identified, err := w.identifyCached(ctx, job)
	if err != nil {
		logWarn("Scan skipped for %s: its file could not be read, and its name and version alone give wrong results: %v", job, err)
		return
	}
	w.scanOne(ctx, identified)
}

// scanOne requests the scan of one artifact (one platform of an image),
// bringing in or generating an SBOM for images that have none.
func (w *ScannerWorker) scanOne(ctx context.Context, job ScanJob) {
	if job.Ecosystem == "docker" && !w.scanned.claim(job.Repo+"|"+job.ArtifactID) {
		w.debugf("scan: %s (%s) already scanned in this sweep", job, job.ArtifactID)
		return
	}
	if job.Platform != "" && w.recentlyScanned(ctx, job) {
		return
	}

	// Bring the origin's SBOM, signatures, attestations and VEX in first, so
	// the scan can use an SBOM the origin already publishes.
	originSBOM := job.SBOMAttached
	if job.Ecosystem == "docker" && w.cfg.OriginSync && w.syncOrigin(ctx, job) {
		originSBOM = true
	}

	status, body, scanners, err := w.requestScan(ctx, job)
	if err != nil {
		logError("Scan trigger failed for %s: %v", job, err)
		return
	}

	// Docker image without an SBOM: wait for the origin's SBOM to be
	// ingested, otherwise generate one; then scan again.
	if status == http.StatusUnprocessableEntity && job.Ecosystem == "docker" && isNoSBOM(body) {
		if originSBOM {
			if status, body, scanners, err = w.rescanAfterSBOM(ctx, job); err != nil {
				return
			}
		}
		if status == http.StatusUnprocessableEntity && w.cfg.GenerateSBOM && w.sbomPossible(ctx, job) {
			// Try the generators in order (OA_SBOM_GENERATORS): OpenArtifact's
			// own generator first, then syft.
			for i, gen := range w.cfg.SBOMGenerators {
				w.debugf("scan: %s has no SBOM; trying generator %s", job, gen)
				var attached bool
				switch gen {
				case "openartifact":
					// It can only attach an SBOM to an image in a hosted repository.
					attached = !job.proxySBOM() && w.openArtifactSBOM(ctx, job)
				case "syft":
					attached = w.syftSBOM(ctx, job)
				}
				if !attached {
					continue
				}
				if status, body, scanners, err = w.rescanAfterSBOM(ctx, job); err != nil {
					return
				}
				if status != http.StatusUnprocessableEntity {
					break
				}
				if i < len(w.cfg.SBOMGenerators)-1 {
					logInfo("Scan of %s still has no usable SBOM after the %s SBOM; trying %s", job, gen, w.cfg.SBOMGenerators[i+1])
				}
			}
		}
	}

	w.reportScan(job, status, body, scanners)
}

// rescanAfterSBOM requests the scan again while OpenArtifact ingests a newly
// pushed SBOM (it answers 422 no_sbom until then). OpenArtifact starts a scan
// of its own when an SBOM arrives and answers 409 while that runs: the scan with
// the configured scanners follows it.
func (w *ScannerWorker) rescanAfterSBOM(ctx context.Context, job ScanJob) (int, []byte, []string, error) {
	var (
		status   int
		body     []byte
		scanners []string
		err      error
	)
	busyUntil := time.Now().Add(scanRunLimit)
	for attempt := 1; attempt <= w.cfg.SBOMScanRetries; {
		status, body, scanners, err = w.requestScan(ctx, job)
		if err != nil {
			logError("Scan trigger failed for %s after attaching SBOM: %v", job, err)
			return 0, nil, nil, err
		}
		switch {
		case status == http.StatusConflict && time.Now().Before(busyUntil):
			w.debugf("scan: %s is being scanned by OpenArtifact itself, waiting %s", job, w.cfg.SBOMScanDelay)
		case status == http.StatusUnprocessableEntity:
			w.debugf("scan: %s SBOM not ingested yet (attempt %d/%d), waiting %s", job, attempt, w.cfg.SBOMScanRetries, w.cfg.SBOMScanDelay)
			attempt++
		default:
			return status, body, scanners, nil
		}
		select {
		case <-ctx.Done():
			return 0, nil, nil, ctx.Err()
		case <-time.After(w.cfg.SBOMScanDelay):
		}
	}
	return status, body, scanners, nil
}

// requestScan sends one VulnScanRequest and returns the HTTP status, the
// response body and the scanners that were requested.
func (w *ScannerWorker) requestScan(ctx context.Context, job ScanJob) (int, []byte, []string, error) {
	// VulnScanRequest: package_name/package_version are required except for
	// docker, which scans the image's SBOM by manifest digest.
	payload := map[string]any{
		"artifact_id": job.ArtifactID,
		"ecosystem":   job.Ecosystem,
	}
	if job.Ecosystem != "docker" {
		payload["package_name"] = job.Name
		payload["package_version"] = job.Version
	}
	scanners := w.scannersFor(ctx, job)
	if len(scanners) > 0 {
		payload["scanners"] = scanners
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("encode scan payload: %w", err)
	}

	reqURL := fmt.Sprintf("%s/api/v1/repositories/%s/vuln/scan", w.cfg.BaseURL, url.PathEscape(job.scanRepo()))
	w.debugf("scan: request body %s", body)

	send := func() (int, []byte, time.Duration, error) {
		req, err := http.NewRequestWithContext(context.WithValue(ctx, no429RetryKey{}, true), http.MethodPost, reqURL, bytes.NewReader(body))
		if err != nil {
			return 0, nil, 0, fmt.Errorf("build scan request: %w", err)
		}
		if w.cfg.APIToken != "" {
			req.Header.Set("Authorization", "Bearer "+w.cfg.APIToken)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := w.doWithRetry(ctx, req)
		if err != nil {
			return 0, nil, 0, err
		}
		defer func() { _ = resp.Body.Close() }()
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, respBody, retryAfter(resp), nil
	}

	status, respBody, ra, err := send()
	if err != nil {
		return 0, nil, nil, err
	}

	// 429 too_many_scans: all of OpenArtifact's scan slots are busy. Wait for
	// a free slot instead of dropping the scan.
	if status == http.StatusTooManyRequests && w.cfg.ScanSlotWait > 0 {
		started := time.Now()
		deadline := started.Add(w.cfg.ScanSlotWait)
		logInfo("OpenArtifact has no free scan slot for %s (HTTP 429); waiting for one, up to %s", job, w.cfg.ScanSlotWait)
		for status == http.StatusTooManyRequests && time.Now().Before(deadline) {
			wait := max(w.cfg.ScanSlotPoll, ra)
			wait = min(wait, time.Until(deadline))
			w.debugf("scan: %s waiting %s for a scan slot", job, wait)
			select {
			case <-ctx.Done():
				return 0, nil, nil, ctx.Err()
			case <-time.After(wait):
			}
			if status, respBody, ra, err = send(); err != nil {
				return 0, nil, nil, err
			}
		}
		if status != http.StatusTooManyRequests {
			w.debugf("scan: %s got a scan slot after %s", job, time.Since(started).Round(time.Second))
		}
	}
	return status, respBody, scanners, nil
}

// reportScan logs the outcome of a scan request.
func (w *ScannerWorker) reportScan(job ScanJob, status int, respBody []byte, scanners []string) {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		w.markDenied(job, status, respBody)
	case status == http.StatusUnprocessableEntity:
		if info, ok := w.repoInfo.Load(job.Repo); ok && strings.EqualFold(info.(Repository).RepoType, "proxy") && !job.proxySBOM() {
			// Nothing can be pushed to a proxy; say it once per repository.
			if w.warnOnce("noscan|" + job.Repo) {
				logWarn("Images in proxy repository %q have no SBOM and are not scanned: %s. Further images of this repository are logged at debug level", job.Repo, w.whyNoProxySBOM())
			}
			w.debugf("scan: skipped %s -> HTTP 422 (proxy repository, no SBOM)", job)
			return
		}
		hint := "push the image with an SBOM, or set OA_GENERATE_SBOM=true"
		if w.cfg.GenerateSBOM {
			hint = "no SBOM could be generated and attached; see the messages above"
		}
		logWarn("Scan skipped for %s -> HTTP 422: %s (%s)", job, strings.TrimSpace(string(respBody)), hint)
	case status == http.StatusTooManyRequests:
		logError("Scan of %s not started: OpenArtifact had no free scan slot within %s (HTTP 429: %s). It is retried in the next sweep; raise OA_SCAN_SLOT_WAIT or OpenArtifact's scan slots if this repeats", job, w.cfg.ScanSlotWait, strings.TrimSpace(string(respBody)))
	case status >= 400:
		logError("Scan failed for %s -> HTTP %d: %s", job, status, strings.TrimSpace(string(respBody)))
	default:
		var result struct {
			ID         string `json:"id"`
			ScanStatus string `json:"scan_status"`
		}
		_ = json.Unmarshal(respBody, &result)
		used := "server default"
		if len(scanners) > 0 {
			used = strings.Join(scanners, ",")
		}
		where := ""
		if job.StoreRepo != "" {
			where = ", stored in repository " + job.StoreRepo
		}
		logInfo("Scan started for %s -> HTTP %d (scan id %s, status %s, scanners %s%s)", job, status, orDash(result.ID), orDash(result.ScanStatus), used, where)
	}
}

// parseScanners validates OA_SCANNERS: a comma-separated list of osv, trivy
// and grype (case-insensitive, duplicates removed). Empty means "let
// OpenArtifact choose" (osv).
func parseScanners(raw string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, s := range parseCSVList(strings.ToLower(raw)) {
		if !slices.Contains(knownScanners, s) {
			return nil, fmt.Errorf("unknown scanner %q (allowed: %s)", s, strings.Join(knownScanners, ", "))
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}

// scannersFor returns the scanners to request for job: the configured
// scanners that support its ecosystem and are ready on the server. When none
// qualifies it falls back to osv, which is always ready. A nil result means
// no scanners were configured and OpenArtifact uses its default.
func (w *ScannerWorker) scannersFor(ctx context.Context, job ScanJob) []string {
	if job.Ecosystem == "helm" {
		return []string{"trivy"} // the only one that checks charts
	}
	if len(w.cfg.Scanners) == 0 {
		return nil
	}
	w.refreshScannerStatus(ctx, job.Repo)

	var out []string
	for _, s := range w.cfg.Scanners {
		switch {
		case !scannerSupport[s][job.Ecosystem]:
			w.debugf("scan: %s leaves out %s (does not support ecosystem %s)", job, s, job.Ecosystem)
		case !w.scanners.isReady(s):
			w.debugf("scan: %s leaves out %s (not ready on the server)", job, s)
		default:
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		w.debugf("scan: %s falls back to osv (none of %v can scan it now)", job, w.cfg.Scanners)
		return []string{"osv"}
	}
	return out
}

// refreshScannerStatus asks OpenArtifact which scanners can run, at most once
// per scannerCheckTTL. Only needed when trivy or grype is configured: osv is
// always ready.
func (w *ScannerWorker) refreshScannerStatus(ctx context.Context, repo string) {
	if !slices.ContainsFunc(w.cfg.Scanners, func(s string) bool { return s != "osv" }) {
		return
	}
	st := &w.scanners
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.checkedAt.IsZero() && time.Since(st.checkedAt) < scannerCheckTTL {
		return
	}

	type scannerInfo struct {
		Name    string  `json:"name"`
		Ready   bool    `json:"ready"`
		Code    *string `json:"code"`
		Message *string `json:"message"`
	}
	var result struct {
		Scanners []scannerInfo `json:"scanners"`
	}
	err := func() error {
		reqURL := fmt.Sprintf("%s/api/v1/repositories/%s/vuln/scanners", w.cfg.BaseURL, url.PathEscape(repo))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return err
		}
		if w.cfg.APIToken != "" {
			req.Header.Set("Authorization", "Bearer "+w.cfg.APIToken)
		}
		resp, err := w.doWithRetry(ctx, req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		return json.Unmarshal(body, &result)
	}()
	st.checkedAt = time.Now()
	if err != nil {
		logWarn("Could not check scanner readiness (%v); requesting %v as configured", err, w.cfg.Scanners)
		st.ready = nil
		return
	}

	prev := st.ready
	st.ready = map[string]bool{}
	for _, sc := range result.Scanners {
		st.ready[sc.Name] = sc.Ready
	}
	for _, s := range w.cfg.Scanners {
		ready, known := st.ready[s]
		if !known {
			ready = s == "osv" // a scanner the server does not report cannot run
			st.ready[s] = ready
		}
		wasReady, hadPrev := prev[s]
		switch {
		case !ready && (!hadPrev || wasReady):
			reason := "not reported by the server"
			for _, sc := range result.Scanners {
				if sc.Name == s {
					reason = strings.Trim(deref(sc.Code)+": "+deref(sc.Message), ": ")
				}
			}
			logWarn("Scanner %s is not ready on OpenArtifact (%s); it is left out of scan requests until it is", s, reason)
		case ready && hadPrev && !wasReady:
			logInfo("Scanner %s is ready again; it is included in scan requests", s)
		default:
			w.debugf("scanners: %s ready=%v", s, ready)
		}
	}
}

func (st *scannerStatus) isReady(name string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.ready == nil {
		return true
	}
	return st.ready[name]
}

func (st *scannerStatus) invalidate() {
	st.mu.Lock()
	st.checkedAt = time.Time{}
	st.mu.Unlock()
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (w *ScannerWorker) doWithRetry(ctx context.Context, req *http.Request) (*http.Response, error) {
	var resp *http.Response
	var err error

	delay := w.cfg.RetryDelay
	if delay <= 0 {
		delay = 3 * time.Second
	}

	for attempt := 0; attempt <= w.cfg.RetryMax; attempt++ {
		if attempt > 0 {
			if req.GetBody != nil {
				req.Body, err = req.GetBody()
				if err != nil {
					return nil, fmt.Errorf("reset request body for retry: %w", err)
				}
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
			delay = min(delay*2, 60*time.Second)
		}

		w.debugf("http: -> %s %s (attempt %d/%d, auth=%v)", req.Method, req.URL.Redacted(), attempt+1, w.cfg.RetryMax+1, req.Header.Get("Authorization") != "")
		started := time.Now()
		resp, err = w.client.Do(req)
		if err != nil {
			w.debugf("http: <- %s %s FAILED after %s: %v", req.Method, req.URL.Redacted(), time.Since(started), err)
		} else {
			w.debugf("http: <- %s %s %s in %s", req.Method, req.URL.Redacted(), resp.Status, time.Since(started))
		}
		if err == nil && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			return resp, nil
		}
		if err == nil && resp.StatusCode == http.StatusTooManyRequests && ctx.Value(no429RetryKey{}) != nil {
			return resp, nil // the caller handles 429 itself (scan slot wait)
		}
		if attempt == w.cfg.RetryMax {
			break // keep the last response (and its body) for the caller
		}

		wait := delay
		if resp != nil {
			if ra := retryAfter(resp); ra > wait {
				wait = ra
				delay = ra
			}
			_ = resp.Body.Close()
		}
		switch {
		case err != nil:
			logWarn("Connection error on %s %s: %v; retrying (attempt %d/%d) in %s", req.Method, req.URL.Path, err, attempt+1, w.cfg.RetryMax, wait)
		case resp.StatusCode == http.StatusTooManyRequests:
			// OpenArtifact is busy (e.g. all scan slots in use): expected under load.
			w.debugf("http: %s %s busy (HTTP 429); retrying (attempt %d/%d) in %s", req.Method, req.URL.Path, attempt+1, w.cfg.RetryMax, wait)
		default:
			logWarn("Transient HTTP %d on %s %s; retrying (attempt %d/%d) in %s", resp.StatusCode, req.Method, req.URL.Path, attempt+1, w.cfg.RetryMax, wait)
		}
	}

	if err != nil {
		return nil, fmt.Errorf("request failed after %d retries: %w", w.cfg.RetryMax, err)
	}
	return resp, nil
}

// no429RetryKey marks a context whose requests handle HTTP 429 themselves.
type no429RetryKey struct{}

// retryAfter reads a Retry-After header (seconds or HTTP date), capped at 5m.
func retryAfter(resp *http.Response) time.Duration {
	v := strings.TrimSpace(resp.Header.Get("Retry-After"))
	if v == "" {
		return 0
	}
	var d time.Duration
	if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = time.Until(t)
	}
	return max(0, min(d, 5*time.Minute))
}

// Log levels, printed as a fixed-width tag after the timestamp, e.g.
//
//	2026/12/13 15:32:01 [INFO]  Listening on :9090 ...
//	2026/12/13 15:32:01 [DEBUG] http: -> GET ...
const (
	levelDebug = "DEBUG"
	levelInfo  = "INFO"
	levelWarn  = "WARN"
	levelError = "ERROR"
	levelFatal = "FATAL"
)

func logAt(level, format string, args ...any) {
	log.Printf("%-7s "+format, append([]any{"[" + level + "]"}, args...)...)
}

func logInfo(format string, args ...any)  { logAt(levelInfo, format, args...) }
func logWarn(format string, args ...any)  { logAt(levelWarn, format, args...) }
func logError(format string, args ...any) { logAt(levelError, format, args...) }

func logFatal(format string, args ...any) {
	logAt(levelFatal, format, args...)
	os.Exit(1)
}

// markDenied records that scans in job.Repo are not permitted and logs one
// actionable error explaining what is missing.
func (w *ScannerWorker) markDenied(job ScanJob, status int, body []byte) {
	var apiErr struct {
		Action string `json:"action"`
		Error  string `json:"error"`
	}
	_ = json.Unmarshal(body, &apiErr)

	if _, already := w.denied.Swap(job.Repo, time.Now().Add(deniedTTL)); already {
		w.debugf("scan: %s also denied (HTTP %d)", job, status)
		return
	}

	var hint string
	switch {
	case status == http.StatusUnauthorized:
		hint = "OA_TOKEN is missing, invalid or expired"
	case apiErr.Action != "":
		hint = fmt.Sprintf("the OA_TOKEN account needs the %q permission on repository %q", apiErr.Action, job.Repo)
	default:
		hint = fmt.Sprintf("the OA_TOKEN account is not allowed to trigger scans on repository %q", job.Repo)
	}
	logError("Scan denied for %s -> HTTP %d: %s; %s. Skipping remaining packages of %q for %s or until the next sweep",
		job, status, strings.TrimSpace(string(body)), hint, job.Repo, deniedTTL)
}

// isDenied reports whether job scans for repo are currently being skipped.
func (w *ScannerWorker) isDenied(repo string) bool {
	v, ok := w.denied.Load(repo)
	if !ok {
		return false
	}
	if time.Now().After(v.(time.Time)) {
		w.denied.CompareAndDelete(repo, v)
		w.debugf("scan: retrying repository %q after permission back-off", repo)
		return false
	}
	return true
}

// debugEnabled reports whether debug output is requested via the -debug/--debug
// flag, OA_DEBUG=true or OA_LOG_LEVEL=debug.
// debugf logs only when debug output is enabled.
func (w *ScannerWorker) debugf(format string, args ...any) {
	if w.cfg.Debug {
		logAt(levelDebug, format, args...)
	}
}

// logConfig prints the effective configuration in debug mode. Secrets are
// never printed, only whether they are set.
func (w *ScannerWorker) logConfig() {
	if !w.cfg.Debug {
		return
	}
	set := func(v string) string {
		if v == "" {
			return "<unset>"
		}
		return "<set>"
	}
	excluded := make([]string, 0, len(w.cfg.ExcludeRepos))
	for r := range w.cfg.ExcludeRepos {
		excluded = append(excluded, r)
	}
	sort.Strings(excluded)

	w.debugf("config: OA_URL=%s", w.cfg.BaseURL)
	w.debugf("config: OA_SCAN_ALL=%v OA_REPO=%q OA_EXCLUDE_REPOS=%v", w.cfg.ScanAllRepos, w.cfg.TargetRepo, excluded)
	w.debugf("config: OA_SCAN_CRON=%q OA_SCAN_CRON_ENABLED=%v OA_SCAN_ON_STARTUP=%v", w.cfg.ScanCron, w.cfg.CronEnabled, w.cfg.ScanOnStartup)
	w.debugf("config: OA_SCANNERS=%v (empty = server default)", w.cfg.Scanners)
	w.debugf("config: OA_PLATFORMS=%s", platformsString(w.cfg.Platforms))
	w.debugf("config: OA_GENERATE_SBOM=%v OA_REGISTRY=%s OA_REGISTRY_INSECURE=%v", w.cfg.GenerateSBOM, w.cfg.Registry, w.cfg.RegistryInsecure)
	w.debugf("config: OA_SCAN_LICENSES=%v OA_SCAN_CHART_IMAGES=%v OA_SCAN_CHART_CONFIG=%v", w.cfg.ScanLicenses, w.cfg.ScanChartImages, w.cfg.ScanChartConfig)
	w.debugf("config: OA_SBOM_GENERATORS=%s OA_SBOM_PUSH=%v OA_SBOM_BUILDKIT=%v OA_PROXY_SBOM_REPO=%q OA_SCAN_SLOT_WAIT=%s", strings.Join(w.cfg.SBOMGenerators, ","), w.cfg.SBOMPush, w.cfg.BuildKitAttestations, w.cfg.ProxySBOMRepo, w.cfg.ScanSlotWait)
	w.debugf("config: OA_ORIGIN_SYNC=%v OA_ORIGINS=%v OA_ORIGIN_BACKOFF=%s", w.cfg.OriginSync, w.cfg.Origins, w.cfg.OriginBackoff)
	w.debugf("config: OA_VERIFY_SIGNATURES=%v OA_IMPORT_UNSIGNED=%v OA_TRUST_KEYS=%v", w.cfg.VerifySignatures, w.cfg.ImportUnsigned, w.cfg.TrustKeys)
	w.debugf("config: OA_RETRY_MAX=%d OA_RETRY_DELAY=%s LISTEN_ADDR=%s", w.cfg.RetryMax, w.cfg.RetryDelay, w.cfg.ListenAddr)
	w.debugf("config: OA_TOKEN=%s OA_WEBHOOK_SECRET=%s OA_TRIGGER_TOKEN=%s", set(w.cfg.APIToken), set(w.cfg.WebhookSecret), set(w.cfg.TriggerToken))
}

func verifyHMAC(payload []byte, signatureHeader, secret string) bool {
	sig := strings.TrimPrefix(signatureHeader, "sha256=")
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(sig), []byte(expected))
}

// registryFromURL derives the registry host[:port] from OA_URL and whether it
// is plain HTTP. OpenArtifact serves the registry API (/v2/) on the same origin.
func registryFromURL(base string) (string, bool) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return "", false
	}
	return u.Host, u.Scheme == "http"
}

func parseCSVList(raw string) []string {
	var list []string
	for _, item := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			list = append(list, trimmed)
		}
	}
	return list
}

func parseCSVSet(raw string) map[string]bool {
	set := make(map[string]bool)
	for _, item := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			set[trimmed] = true
		}
	}
	return set
}
