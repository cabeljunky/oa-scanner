package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/robfig/cron/v3"
	"go.yaml.in/yaml/v3"
)

// ---------------------------------------------------------------------------
// Configuration sources
//
// Every setting has an environment variable name (OA_URL, OA_SCAN_CRON, ...).
// A YAML file (OA_CONFIG or -config) can provide the same settings under
// readable keys. The file leads: a setting in the file wins over the same
// environment variable; the environment fills in what the file leaves out.
// ---------------------------------------------------------------------------

// configSource returns the raw value of a setting, "" when it is not set.
type configSource func(key string) string

// fileValues holds the settings read from the YAML file at startup. The
// process re-executes itself on a config change, so it is set once.
var fileValues map[string]string

// newConfigSource looks keys up in file first, then in the environment.
func newConfigSource(file map[string]string) configSource {
	return func(key string) string {
		if v := file[key]; v != "" {
			return v
		}
		return os.Getenv(key)
	}
}

func defaultSource() configSource { return newConfigSource(fileValues) }

func (s configSource) str(key, fallback string) string {
	if v := s(key); v != "" {
		return v
	}
	return fallback
}

func (s configSource) boolean(key string, fallback bool) bool {
	if v := s(key); v != "" {
		if parsed, err := strconv.ParseBool(v); err == nil {
			return parsed
		}
	}
	return fallback
}

func (s configSource) integer(key string, fallback int) int {
	if v := s(key); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed >= 0 {
			return parsed
		}
	}
	return fallback
}

func (s configSource) duration(key string, fallback time.Duration) time.Duration {
	if v := s(key); v != "" {
		if parsed, err := time.ParseDuration(v); err == nil && parsed > 0 {
			return parsed
		}
	}
	return fallback
}

// secret prefers KEY_FILE (a file holding the secret) over KEY.
func (s configSource) secret(key string) string {
	if filePath := s(key + "_FILE"); filePath != "" {
		if data, err := os.ReadFile(filePath); err == nil {
			return strings.TrimSpace(string(data))
		}
	}
	return s(key)
}

func (s configSource) debug(args []string) bool {
	for _, a := range args {
		if a == "-debug" || a == "--debug" {
			return true
		}
	}
	return s.boolean("OA_DEBUG", false) || strings.EqualFold(strings.TrimSpace(s("OA_LOG_LEVEL")), "debug")
}

func getEnv(key, fallback string) string        { return defaultSource().str(key, fallback) }
func getBoolEnv(key string, fallback bool) bool { return defaultSource().boolean(key, fallback) }
func getIntEnv(key string, fallback int) int    { return defaultSource().integer(key, fallback) }
func getSecret(envKey string) string            { return defaultSource().secret(envKey) }
func debugEnabled(args []string) bool           { return defaultSource().debug(args) }
func parseDurationEnv(key string, fallback time.Duration) time.Duration {
	return defaultSource().duration(key, fallback)
}

// cronDisabled reports whether the periodic scan is switched off.
func cronDisabled(cfg Config) bool {
	return !cfg.CronEnabled || cfg.ScanCron == "" ||
		strings.EqualFold(cfg.ScanCron, "off") || strings.EqualFold(cfg.ScanCron, "disabled")
}

// buildConfig reads every setting from src. It returns an error instead of
// exiting so a changed config file can be checked before the restart.
func buildConfig(src configSource, args []string) (Config, error) {
	scanAll := src.boolean("OA_SCAN_ALL", true)
	targetRepo := src("OA_REPO")
	if !scanAll && targetRepo == "" {
		targetRepo = "default"
	}
	cfg := Config{
		BaseURL:       strings.TrimRight(src.str("OA_URL", "http://localhost:8080"), "/"),
		APIToken:      src.secret("OA_TOKEN"),
		ScanAllRepos:  scanAll,
		TargetRepo:    targetRepo,
		ExcludeRepos:  parseCSVSet(src("OA_EXCLUDE_REPOS")),
		WebhookSecret: src.secret("OA_WEBHOOK_SECRET"),
		TriggerToken:  src.secret("OA_TRIGGER_TOKEN"),
		ListenAddr:    src.str("LISTEN_ADDR", ":9090"),
		ScanCron:      strings.TrimSpace(src.str("OA_SCAN_CRON", "0 */6 * * *")),
		CronEnabled:   src.boolean("OA_SCAN_CRON_ENABLED", true),
		ScanOnStartup: src.boolean("OA_SCAN_ON_STARTUP", true),
		RetryMax:      src.integer("OA_RETRY_MAX", 5),
		RetryDelay:    src.duration("OA_RETRY_DELAY", 3*time.Second),
		Debug:         src.debug(args),
	}
	var err error
	if cfg.Scanners, err = parseScanners(src("OA_SCANNERS")); err != nil {
		return cfg, fmt.Errorf("invalid OA_SCANNERS: %w", err)
	}
	cfg.ScanLicenses = src.boolean("OA_SCAN_LICENSES", false)
	cfg.ScanChartImages = src.boolean("OA_SCAN_CHART_IMAGES", false)
	cfg.ScanChartConfig = src.boolean("OA_SCAN_CHART_CONFIG", false)
	cfg.GenerateSBOM = src.boolean("OA_GENERATE_SBOM", false)
	if cfg.SBOMGenerators, err = parseSBOMGenerators(src.str("OA_SBOM_GENERATORS", "openartifact,syft")); err != nil {
		return cfg, fmt.Errorf("invalid OA_SBOM_GENERATORS: %w", err)
	}
	cfg.ScanSlotWait = src.duration("OA_SCAN_SLOT_WAIT", 15*time.Minute)
	cfg.SBOMPush = src.boolean("OA_SBOM_PUSH", true)
	cfg.ProxySBOMRepo = strings.TrimSpace(src("OA_PROXY_SBOM_REPO"))
	cfg.BuildKitAttestations = src.boolean("OA_SBOM_BUILDKIT", true)
	cfg.ScanSlotPoll = 15 * time.Second
	cfg.Registry, cfg.RegistryInsecure = registryFromURL(cfg.BaseURL)
	cfg.Registry = src.str("OA_REGISTRY", cfg.Registry)
	cfg.RegistryInsecure = src.boolean("OA_REGISTRY_INSECURE", cfg.RegistryInsecure)
	cfg.SBOMScanRetries = 5
	cfg.SBOMScanDelay = 2 * time.Second
	if cfg.Platforms, err = parsePlatforms(src.str("OA_PLATFORMS", "all")); err != nil {
		return cfg, fmt.Errorf("invalid OA_PLATFORMS: %w", err)
	}
	cfg.OriginSync = src.boolean("OA_ORIGIN_SYNC", false)
	if cfg.Origins, err = parseOrigins(src("OA_ORIGINS")); err != nil {
		return cfg, fmt.Errorf("invalid OA_ORIGINS: %w", err)
	}
	cfg.OriginBackoff = src.duration("OA_ORIGIN_BACKOFF", 30*time.Minute)
	cfg.VerifySignatures = src.boolean("OA_VERIFY_SIGNATURES", true)
	cfg.ImportUnsigned = src.boolean("OA_IMPORT_UNSIGNED", false)
	if cfg.TrustKeys, err = parseTrustKeys(src("OA_TRUST_KEYS")); err != nil {
		return cfg, fmt.Errorf("invalid OA_TRUST_KEYS: %w", err)
	}
	if !cronDisabled(cfg) {
		if _, err := cron.ParseStandard(cfg.ScanCron); err != nil {
			return cfg, fmt.Errorf("invalid OA_SCAN_CRON expression %q: %w", cfg.ScanCron, err)
		}
	}
	return cfg, nil
}

// ---------------------------------------------------------------------------
// YAML file
// ---------------------------------------------------------------------------

// yamlKeys maps the YAML keys (sections joined with ".") to settings.
var yamlKeys = map[string]string{
	"url":                 "OA_URL",
	"token":               "OA_TOKEN",
	"token_file":          "OA_TOKEN_FILE",
	"webhook_secret":      "OA_WEBHOOK_SECRET",
	"webhook_secret_file": "OA_WEBHOOK_SECRET_FILE",
	"trigger_token":       "OA_TRIGGER_TOKEN",
	"trigger_token_file":  "OA_TRIGGER_TOKEN_FILE",
	"listen_addr":         "LISTEN_ADDR",
	"debug":               "OA_DEBUG",
	"log_level":           "OA_LOG_LEVEL",

	"scan.all":           "OA_SCAN_ALL",
	"scan.repo":          "OA_REPO",
	"scan.exclude_repos": "OA_EXCLUDE_REPOS",
	"scan.cron":          "OA_SCAN_CRON",
	"scan.cron_enabled":  "OA_SCAN_CRON_ENABLED",
	"scan.on_startup":    "OA_SCAN_ON_STARTUP",
	"scan.scanners":      "OA_SCANNERS",
	"scan.licenses":      "OA_SCAN_LICENSES",
	"scan.chart_images":  "OA_SCAN_CHART_IMAGES",
	"scan.chart_config":  "OA_SCAN_CHART_CONFIG",
	"scan.platforms":     "OA_PLATFORMS",
	"scan.slot_wait":     "OA_SCAN_SLOT_WAIT",

	"retry.max":   "OA_RETRY_MAX",
	"retry.delay": "OA_RETRY_DELAY",

	"sbom.generate":   "OA_GENERATE_SBOM",
	"sbom.generators": "OA_SBOM_GENERATORS",
	"sbom.push":       "OA_SBOM_PUSH",
	"sbom.buildkit":   "OA_SBOM_BUILDKIT",
	"sbom.proxy_repo": "OA_PROXY_SBOM_REPO",

	"registry.host":     "OA_REGISTRY",
	"registry.insecure": "OA_REGISTRY_INSECURE",

	"origin.sync":    "OA_ORIGIN_SYNC",
	"origin.origins": "OA_ORIGINS",
	"origin.backoff": "OA_ORIGIN_BACKOFF",

	"verify.signatures":      "OA_VERIFY_SIGNATURES",
	"verify.import_unsigned": "OA_IMPORT_UNSIGNED",
	"verify.trust_keys":      "OA_TRUST_KEYS",
}

// envNames is the set of setting names, so the YAML file may also use them
// directly (OA_URL: ...).
var envNames = func() map[string]bool {
	m := map[string]bool{}
	for _, v := range yamlKeys {
		m[v] = true
	}
	return m
}()

// configPath returns the YAML file from -config/--config or OA_CONFIG.
func configPath(args []string) string {
	for i, a := range args {
		for _, flag := range []string{"-config", "--config"} {
			if a == flag && i+1 < len(args) {
				return args[i+1]
			}
			if v, ok := strings.CutPrefix(a, flag+"="); ok {
				return v
			}
		}
	}
	return os.Getenv("OA_CONFIG")
}

// loadConfigFile reads the YAML file into setting name -> value.
func loadConfigFile(path string) (map[string]string, []byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	values, err := parseConfigYAML(data)
	return values, data, err
}

func parseConfigYAML(data []byte) (map[string]string, error) {
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse YAML: %w", err)
	}
	values := map[string]string{}
	var unknown []string
	var walk func(prefix string, m map[string]any) error
	walk = func(prefix string, m map[string]any) error {
		for k, v := range m {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			env, known := yamlKeys[key]
			if !known && prefix == "" && envNames[k] {
				env, known = k, true
			}
			if !known {
				if sub, ok := v.(map[string]any); ok {
					if err := walk(key, sub); err != nil {
						return err
					}
					continue
				}
				unknown = append(unknown, key)
				continue
			}
			s, err := yamlValue(v)
			if err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			values[env] = s
		}
		return nil
	}
	if err := walk("", root); err != nil {
		return nil, err
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("unknown keys: %s", strings.Join(unknown, ", "))
	}
	return values, nil
}

// yamlScalar formats a single YAML value.
func yamlScalar(v any) (string, error) {
	switch t := v.(type) {
	case nil:
		return "", nil
	case string:
		return t, nil
	case bool, int, int64, uint64, float64:
		return fmt.Sprint(t), nil
	default:
		return "", fmt.Errorf("expected a single value, got %v", v)
	}
}

// yamlValue turns a YAML value into the string format of the setting:
// lists become "a,b", maps become "k=v,k2=v2" (their items must be single
// values).
func yamlValue(v any) (string, error) {
	switch t := v.(type) {
	case []any:
		parts := make([]string, 0, len(t))
		for _, item := range t {
			s, err := yamlScalar(item)
			if err != nil {
				return "", err
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, ","), nil
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(t))
		for _, k := range keys {
			s, err := yamlScalar(t[k])
			if err != nil {
				return "", err
			}
			parts = append(parts, k+"="+s)
		}
		return strings.Join(parts, ","), nil
	default:
		return yamlScalar(v)
	}
}

// shadowedKeys lists environment variables that a file setting overrides.
func shadowedKeys(values map[string]string) []string {
	var keys []string
	for k := range values {
		if os.Getenv(k) != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

// ---------------------------------------------------------------------------
// Watching the file
// ---------------------------------------------------------------------------

// watchConfigFile calls onChange once the file at path has new, valid
// content. loaded is the content the process started with, nil when the file
// was missing or unreadable at startup; then the first valid content counts as
// a change, so a file that appears later is picked up.
//
// It watches the directory, so editors that replace the file and Kubernetes
// ConfigMap symlink swaps are seen; events are debounced and the content is
// compared, so touching the file does nothing. It also polls every
// configPoll, which covers a directory that does not exist yet and mounts
// that deliver no events. An invalid or missing file is reported once and
// ignored: the running configuration stays.
func watchConfigFile(ctx context.Context, path string, loaded []byte, args []string, onChange func()) {
	var last *[32]byte
	if loaded != nil {
		sum := sha256.Sum256(loaded)
		last = &sum
	}
	reported := "" // last problem logged, so a poll does not repeat it

	// The directory is watched as soon as it exists; until then (and when
	// fsnotify is unavailable) the poll below does the work.
	var events <-chan fsnotify.Event
	var errs <-chan error
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		logWarn("Config watcher unavailable (%v); checking %s every %s", err, path, configPoll)
	} else {
		go func() { <-ctx.Done(); watcher.Close() }()
	}
	watchDir := func(quiet bool) {
		if watcher == nil || events != nil {
			return
		}
		if err := watcher.Add(filepath.Dir(path)); err != nil {
			if !quiet {
				logWarn("Cannot watch %s yet (%v); checking %s every %s", filepath.Dir(path), err, path, configPoll)
			}
			return
		}
		events, errs = watcher.Events, watcher.Errors
	}
	watchDir(false)

	// check returns true when onChange was called.
	check := func() bool {
		data, err := os.ReadFile(path)
		if err != nil {
			msg := fmt.Sprintf("Config file %s cannot be read (%v)", path, err)
			if os.IsNotExist(err) {
				msg = fmt.Sprintf("Config file %s does not exist", path)
			}
			if msg != reported {
				reported = msg
				if last != nil {
					logError("%s; keeping the running configuration", msg)
				} else {
					logError("%s; running on environment variables and defaults until it appears", msg)
				}
			}
			return false
		}
		sum := sha256.Sum256(data)
		if last != nil && bytes.Equal(sum[:], last[:]) {
			reported = ""
			return false
		}
		values, err := parseConfigYAML(data)
		if err == nil {
			_, err = buildConfig(newConfigSource(values), args)
		}
		if err != nil {
			msg := fmt.Sprintf("Config file %s is invalid (%v)", path, err)
			if msg != reported {
				reported = msg
				logError("%s; not loaded, keeping the running configuration", msg)
			}
			return false
		}
		if last == nil {
			logInfo("Config file %s is now available and valid; restarting to load it", path)
		} else {
			logInfo("Config file %s changed; restarting to load it", path)
		}
		onChange()
		return true
	}

	go func() {
		ticker := time.NewTicker(configPoll)
		defer ticker.Stop()
		var debounce <-chan time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case err, ok := <-errs:
				if !ok {
					errs = nil
					continue
				}
				logWarn("Config watcher: %v", err)
			case _, ok := <-events:
				if !ok {
					events = nil
					continue
				}
				debounce = time.After(configDebounce)
			case <-debounce:
				debounce = nil
				if check() {
					return
				}
			case <-ticker.C:
				watchDir(true)
				if check() {
					return
				}
			}
		}
	}()
}

// configDebounce is how long the watcher waits for a write to settle.
var configDebounce = 500 * time.Millisecond

// configPoll is how often the watcher re-reads the file regardless of events.
var configPoll = 10 * time.Second
