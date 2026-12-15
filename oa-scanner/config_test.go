package main

import (
	"context"
	"oa-scanner/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sampleYAML = `
url: http://openartifact:8080/
token_file: /run/secrets/oa_token
debug: true
scan:
  all: true
  exclude_repos: [brew, nix]
  cron: "0 3 * * *"
  cron_enabled: false
  on_startup: false
  scanners: [osv, trivy]
  slot_wait: 5m
retry:
  max: 7
sbom:
  generate: true
  generators: [syft]
origin:
  sync: true
  origins:
    your-software-repo: ghcr.io/bitwarden
    mirror: quay.io
verify:
  trust_keys:
    dhi.io: /keys/dhi.pub
OA_REGISTRY: openartifact:8080
`

func TestParseConfigYAML(t *testing.T) {
	values, err := parseConfigYAML([]byte(sampleYAML))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"OA_URL":               "http://openartifact:8080/",
		"OA_TOKEN_FILE":        "/run/secrets/oa_token",
		"OA_DEBUG":             "true",
		"OA_SCAN_ALL":          "true",
		"OA_EXCLUDE_REPOS":     "brew,nix",
		"OA_SCAN_CRON":         "0 3 * * *",
		"OA_SCAN_CRON_ENABLED": "false",
		"OA_SCAN_ON_STARTUP":   "false",
		"OA_SCANNERS":          "osv,trivy",
		"OA_SCAN_SLOT_WAIT":    "5m",
		"OA_RETRY_MAX":         "7",
		"OA_GENERATE_SBOM":     "true",
		"OA_SBOM_GENERATORS":   "syft",
		"OA_ORIGIN_SYNC":       "true",
		"OA_ORIGINS":           "mirror=quay.io,your-software-repo=ghcr.io/bitwarden",
		"OA_TRUST_KEYS":        "dhi.io=/keys/dhi.pub",
		"OA_REGISTRY":          "openartifact:8080",
	}
	for k, v := range want {
		if values[k] != v {
			t.Errorf("%s = %q, want %q", k, values[k], v)
		}
	}
	if len(values) != len(want) {
		t.Errorf("got %d settings, want %d: %v", len(values), len(want), values)
	}
}

func TestParseConfigYAML_Errors(t *testing.T) {
	for _, in := range []string{
		"scan:\n  crn: x\n",     // typo
		"nonsense: 1\n",         // unknown top-level key
		"scan: [\n",             // broken YAML
		"url: {a: [1, {b: 2}]}", // nested too deep for a setting
	} {
		if _, err := parseConfigYAML([]byte(in)); err == nil {
			t.Errorf("parseConfigYAML(%q) accepted invalid input", in)
		}
	}
}

func TestBuildConfig_FileAndEnvPrecedence(t *testing.T) {
	values, err := parseConfigYAML([]byte(sampleYAML))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OA_URL", "http://from-env:8080")     // the file leads
	t.Setenv("OA_TRIGGER_TOKEN", "env-only-value") // not in the file: environment fills in
	cfg, err := buildConfig(newConfigSource(values), nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TriggerToken != "env-only-value" {
		t.Errorf("TriggerToken = %q, want the environment value", cfg.TriggerToken)
	}
	if cfg.BaseURL != "http://openartifact:8080" || !cfg.GenerateSBOM ||
		cfg.ScanOnStartup || !cfg.ExcludeRepos["nix"] || cfg.Origins["mirror"] != "quay.io" ||
		cfg.ScanSlotWait != 5*time.Minute || !cfg.Debug {
		t.Errorf("unexpected config: %+v", cfg)
	}
	if !cronDisabled(cfg) {
		t.Error("scan.cron_enabled: false did not disable the cron task")
	}
	if got := shadowedKeys(values); len(got) != 1 || got[0] != "OA_URL" {
		t.Errorf("shadowedKeys = %v", got)
	}
}

func TestBuildConfig_Cron(t *testing.T) {
	src := func(m map[string]string) configSource { return func(k string) string { return m[k] } }

	cfg, err := buildConfig(src(nil), nil)
	if err != nil || cronDisabled(cfg) || cfg.ScanCron != "0 */6 * * *" {
		t.Errorf("default: cron %q disabled=%v err=%v", cfg.ScanCron, cronDisabled(cfg), err)
	}
	for _, m := range []map[string]string{
		{"OA_SCAN_CRON_ENABLED": "false"},
		{"OA_SCAN_CRON": "off"},
		{"OA_SCAN_CRON": "disabled"},
		{"OA_SCAN_CRON_ENABLED": "false", "OA_SCAN_CRON": "not a cron"}, // not validated when off
	} {
		cfg, err := buildConfig(src(m), nil)
		if err != nil || !cronDisabled(cfg) {
			t.Errorf("%v: disabled=%v err=%v", m, cronDisabled(cfg), err)
		}
	}
	if _, err := buildConfig(src(map[string]string{"OA_SCAN_CRON": "every tuesday"}), nil); err == nil {
		t.Error("invalid cron expression accepted")
	}
}

func TestConfigPath(t *testing.T) {
	t.Setenv("OA_CONFIG", "/env.yaml")
	tests := []struct {
		args []string
		want string
	}{
		{nil, "/env.yaml"},
		{[]string{"-config", "/a.yaml"}, "/a.yaml"},
		{[]string{"--config=/b.yaml", "-debug"}, "/b.yaml"},
	}
	for _, tt := range tests {
		if got := configPath(tt.args); got != tt.want {
			t.Errorf("configPath(%v) = %q, want %q", tt.args, got, tt.want)
		}
	}
}

// startWatch runs watchConfigFile with short timings and returns a channel
// that receives on every onChange call.
func startWatch(t *testing.T, path string, loaded []byte) chan struct{} {
	t.Helper()
	oldDebounce, oldPoll := configDebounce, configPoll
	configDebounce, configPoll = 50*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { configDebounce, configPoll = oldDebounce, oldPoll })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	changed := make(chan struct{}, 1)
	watchConfigFile(ctx, path, loaded, nil, func() { changed <- struct{}{} })
	return changed
}

func expectRestart(t *testing.T, changed chan struct{}, why string) {
	t.Helper()
	select {
	case <-changed:
	case <-time.After(3 * time.Second):
		t.Fatalf("no restart after %s", why)
	}
}

func expectNoRestart(t *testing.T, changed chan struct{}, why string) {
	t.Helper()
	select {
	case <-changed:
		t.Fatalf("restart after %s", why)
	case <-time.After(500 * time.Millisecond):
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestWatchConfigFile(t *testing.T) {
	logs := testutil.CaptureLog(t)
	path := filepath.Join(t.TempDir(), "config.yaml")
	initial := "scan:\n  cron_enabled: true\n"
	writeFile(t, path, initial)
	changed := startWatch(t, path, []byte(initial))

	writeFile(t, path, initial)
	expectNoRestart(t, changed, "rewriting the same content")

	writeFile(t, path, "scan:\n  cron: every tuesday\n")
	expectNoRestart(t, changed, "an invalid config")
	if n := strings.Count(logs.String(), "is invalid"); n != 1 {
		t.Errorf("invalid config reported %d times, want once; log:\n%s", n, logs.String())
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	expectNoRestart(t, changed, "removing the file")
	if !strings.Contains(logs.String(), "does not exist; keeping the running configuration") {
		t.Errorf("removed file not reported; log:\n%s", logs.String())
	}

	writeFile(t, path, initial) // back to the loaded content
	expectNoRestart(t, changed, "restoring the loaded content")

	writeFile(t, path, "scan:\n  cron_enabled: false\n")
	expectRestart(t, changed, "a valid change")
}

// A file missing at startup is loaded (by a restart) as soon as it appears.
func TestWatchConfigFile_AppearsLater(t *testing.T) {
	logs := testutil.CaptureLog(t)
	path := filepath.Join(t.TempDir(), "config.yaml")
	changed := startWatch(t, path, nil)
	expectNoRestart(t, changed, "a missing file")

	writeFile(t, path, "scan:\n  cron: nope\n")
	expectNoRestart(t, changed, "an invalid new file")

	writeFile(t, path, "scan:\n  cron_enabled: false\n")
	expectRestart(t, changed, "the file appearing")
	if !strings.Contains(logs.String(), "is now available and valid") {
		t.Errorf("appearance not logged; log:\n%s", logs.String())
	}
}

// The directory may not exist yet either (no fsnotify watch possible); polling
// still finds the file.
func TestWatchConfigFile_DirectoryAppearsLater(t *testing.T) {
	testutil.CaptureLog(t)
	dir := filepath.Join(t.TempDir(), "config")
	path := filepath.Join(dir, "oa-scanner.yaml")
	changed := startWatch(t, path, nil)

	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, "debug: true\n")
	expectRestart(t, changed, "the directory and file appearing")
}
