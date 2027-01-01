package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"oa-scanner/internal/testutil"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// packChart builds a packaged chart from file name -> content.
func packChart(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for file, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: "app/" + file, Mode: 0o644, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const chartYAML = "apiVersion: v2\nname: app\nversion: 1.0.0\n"

func TestRenderedImages(t *testing.T) {
	tests := []struct {
		name    string
		files   map[string]string
		want    []string
		wantErr string
	}{
		{
			name: "containers, custom resources and values", files: map[string]string{
				"values.yaml": "tag: v1\nextra:\n  enabled: false\n",
				"templates/a.yaml": "kind: Deployment\nspec:\n  template:\n    spec:\n" +
					"      initContainers:\n      - image: busybox\n" +
					"      containers:\n      - image: \"quay.io/x/app:{{ .Values.tag }}\"\n---\nkind: Prometheus\nspec:\n  image: quay.io/prom/prom:v2\n",
				"templates/off.yaml":  "{{ if .Values.extra.enabled }}\nimage: quay.io/x/extra:v1\n{{ end }}",
				"templates/cm.yaml":   "kind: ConfigMap\ndata:\n  conf: |\n    image: quay.io/x/text:v1\n",
				"templates/crd.yaml":  "properties:\n  image:\n    type: string\n",
				"templates/NOTES.txt": "image: quay.io/x/notes:v1",
			},
			want: []string{"busybox", "quay.io/prom/prom:v2", "quay.io/x/app:v1"},
		},
		{
			name: "subchart with its own values", files: map[string]string{
				"charts/db/Chart.yaml":       "apiVersion: v2\nname: db\nversion: 2.0.0\n",
				"charts/db/values.yaml":      "image: postgres:16\n",
				"charts/db/templates/d.yaml": "image: {{ .Values.image }}\n",
			},
			want: []string{"postgres:16"},
		},
		{name: "no images", files: map[string]string{"templates/a.yaml": "kind: Service\n"}, want: []string{}},
		{
			name: "a value without a default", files: map[string]string{"templates/a.yaml": `image: {{ required "set image" .Values.image }}`},
			wantErr: "render the chart with its default values",
		},
		{name: "a template that is no YAML", files: map[string]string{"templates/a.yaml": "a: b: c"}, wantErr: "templates/a.yaml"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.files["Chart.yaml"] = chartYAML
			got, err := renderedImages(context.Background(), bytes.NewReader(packChart(t, tt.files)))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !slices.Equal(got, tt.want) {
				t.Errorf("images = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
	if _, err := renderedImages(context.Background(), strings.NewReader("no archive")); err == nil {
		t.Error("a file that is no chart gives no error")
	}
}

func TestImagePaths(t *testing.T) {
	w := newTestWorker("http://oa.test", func(c *Config) { c.Registry = "oa.test" })
	hosted := Repository{Name: "images", RepoType: "hosted"}
	proxy := func(upstream string) Repository {
		return Repository{Name: "mirror", RepoType: "proxy", UpstreamURL: upstream}
	}
	tests := []struct {
		image string
		repo  Repository
		want  []string
	}{
		{"quay.io/jetstack/app:v1", proxy("https://quay.io"), []string{"jetstack/app"}},
		{"quay.io/jetstack/app:v1", proxy("https://quay.io/v2/jetstack"), []string{"app"}},
		{"quay.io/other/app:v1", proxy("https://quay.io/v2/jetstack"), nil},
		{"quay.io/jetstack/app:v1", proxy("https://ghcr.io"), nil},
		{"nginx", proxy("https://registry-1.docker.io"), []string{"library/nginx"}},
		{"grafana/grafana:11", proxy("https://registry-1.docker.io"), []string{"grafana/grafana"}},
		{"quay.io/jetstack/app:v1", proxy("not a url"), nil},
		{"quay.io/jetstack/app:v1", hosted, []string{"jetstack/app", "quay.io/jetstack/app"}},
		{"nginx:1", hosted, []string{"library/nginx", "docker.io/library/nginx", "nginx", "docker.io/nginx"}},
		{"oa.test/images/team/app:v1", hosted, []string{"team/app"}},
		{"oa.test/elsewhere/team/app:v1", hosted, nil},
	}
	for _, tt := range tests {
		ref, err := name.ParseReference(tt.image)
		if err != nil {
			t.Fatal(err)
		}
		if got := w.imagePaths(ref.Context(), tt.repo); !slices.Equal(got, tt.want) {
			t.Errorf("imagePaths(%s, %s %s) = %q, want %q", tt.image, tt.repo.RepoType, tt.repo.UpstreamURL, got, tt.want)
		}
	}
}

// chartFixture is an OpenArtifact with a helm repository that holds one chart
// (next to its index) and a docker repository that holds one of its two images.
type chartFixture struct {
	oa     *fakeOA
	w      *ScannerWorker
	digest string
	// refuse makes vuln/scan refuse the helm ecosystem like an OpenArtifact
	// without support for it.
	refuse      bool
	helmScans   int
	chartStatus int
}

func newChartFixture(t *testing.T, mutate func(*Config)) *chartFixture {
	t.Helper()
	f := &chartFixture{oa: newFakeOA(t), chartStatus: http.StatusOK}
	f.oa.repos = []Repository{
		{Name: "charts", Format: "helm", RepoType: "proxy"},
		{Name: "all", Format: "docker", RepoType: "group"},
		{Name: "images", Format: "docker", RepoType: "hosted"},
	}
	f.oa.repoTypes = map[string]string{"images": "hosted"}
	f.oa.packages["charts"] = []map[string]string{
		{"id": "row-chart", "name": "charts/app-1.0.0.tgz", "version": "", "format": "helm"},
		{"id": "row-index", "name": "index.yaml", "version": "", "format": "helm"},
	}
	chart := packChart(t, map[string]string{
		"Chart.yaml":       chartYAML,
		"templates/a.yaml": "containers:\n- image: quay.io/x/app:v1\n- image: quay.io/x/absent:v1\n",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/repositories/charts/packages/row-chart/download":
			rw.WriteHeader(f.chartStatus)
			_, _ = rw.Write(chart)
		case r.URL.Path == "/api/v1/repositories/charts/vuln/scan" && f.refuse:
			f.helmScans++
			rw.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(rw, `{"code":"validation_failed","error":"ecosystem \"helm\" is not supported by the requested scanners: trivy"}`)
		default:
			f.oa.serve(rw, r)
		}
	}))
	t.Cleanup(srv.Close)

	reg := httptest.NewServer(registry.New())
	t.Cleanup(reg.Close)
	host := strings.TrimPrefix(reg.URL, "http://")
	img, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := name.NewTag(host+"/images/x/app:v1", name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	f.digest = d.String()
	f.w = newTestWorker(srv.URL, func(c *Config) {
		c.Registry, c.RegistryInsecure = host, true
		mutate(c)
	})
	return f
}

// run sweeps the helm repository and works the queue off.
func (f *chartFixture) run() {
	f.w.enqueueRepo(context.Background(), "charts")
	for _, job := range drain(f.w.queue) {
		f.w.triggerScan(context.Background(), job)
	}
}

func TestChart_OffByDefault(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newChartFixture(t, func(*Config) {})
	f.run()
	if f.oa.scanCount() != 0 || !strings.Contains(buf.String(), "[charts] Queued 0 scans, skipped 2 helm packages") {
		t.Errorf("scans = %v\n%s", f.oa.scans, buf)
	}
}

func TestChart_ScansItsImages(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newChartFixture(t, func(c *Config) { c.ScanChartImages = true })
	f.run()
	if want := []string{"images/docker:" + f.digest}; !slices.Equal(f.oa.scans, want) {
		t.Errorf("scans = %q, want %q", f.oa.scans, want)
	}
	for _, want := range []string{
		"[charts] Queued 1 scans, skipped 1 files without a package version",
		"[INFO]  Chart charts/app@1.0.0 deploys 2 images, 1 of them in OpenArtifact",
		"[WARN]  Images of chart charts/app@1.0.0 not scanned, as no docker repository of OpenArtifact has them: quay.io/x/absent:v1",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("log lacks %q\n%s", want, buf)
		}
	}
}

func TestChart_UnreadableIsReported(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newChartFixture(t, func(c *Config) { c.ScanChartImages = true })
	f.chartStatus = http.StatusForbidden
	f.run()
	if f.oa.scanCount() != 0 || !strings.Contains(buf.String(), "[WARN]  Images of chart charts/app@1.0.0 not scanned: package download returned HTTP 403") {
		t.Errorf("scans = %v\n%s", f.oa.scans, buf)
	}
}

func TestChart_ChecksItsConfiguration(t *testing.T) {
	f := newChartFixture(t, func(c *Config) {
		c.ScanChartConfig = true
		c.Scanners = []string{"osv", "grype"} // trivy is the only one that checks charts
	})
	f.run()
	if len(f.oa.bodies) != 1 {
		t.Fatalf("scan requests = %v, want one", f.oa.bodies)
	}
	want := map[string]any{"artifact_id": "row-chart", "ecosystem": "helm", "package_name": "app", "package_version": "1.0.0", "scanners": []any{"trivy"}}
	if fmt.Sprint(f.oa.bodies[0]) != fmt.Sprint(want) {
		t.Errorf("request = %v, want %v", f.oa.bodies[0], want)
	}
}

// An OpenArtifact without the chart check is asked once per sweep, and the
// images of the charts are scanned all the same.
func TestChart_ConfigurationUnsupported(t *testing.T) {
	buf := testutil.CaptureLog(t)
	f := newChartFixture(t, func(c *Config) { c.ScanChartConfig, c.ScanChartImages = true, true })
	f.refuse = true
	f.oa.packages["charts"] = append(f.oa.packages["charts"],
		map[string]string{"id": "row-chart", "name": "charts/other-1.0.0.tgz", "version": "", "format": "helm"})
	f.run()
	if f.helmScans != 1 || strings.Count(buf.String(), "[WARN]  This OpenArtifact version cannot check the configuration of Helm charts") != 1 {
		t.Errorf("asked %d times, want once\n%s", f.helmScans, buf)
	}
	if strings.Contains(buf.String(), "[ERROR]") || f.oa.scanCount() != 1 {
		t.Errorf("scans = %v, want the image\n%s", f.oa.scans, buf)
	}

	f.w.sweep(context.Background(), false)
	if f.w.noChartConfig.Load() {
		t.Error("a new sweep does not ask again")
	}
}

func TestChart_Webhook(t *testing.T) {
	f := newChartFixture(t, func(c *Config) { c.ScanChartConfig = true })
	f.oa.packages["charts"] = []map[string]string{{"id": "row-chart", "name": "app", "version": "1.0.0", "format": "helm"}}
	f.w.triggerScan(context.Background(), ScanJob{Repo: "charts", Name: "app", Version: "1.0.0"})
	if want := []string{"charts/app@1.0.0"}; !slices.Equal(f.oa.scans, want) {
		t.Errorf("scans = %q, want %q", f.oa.scans, want)
	}
}

func TestBuildConfig_ExtraScans(t *testing.T) {
	values, err := parseConfigYAML([]byte("scan:\n  licenses: true\n  chart_images: true\n  chart_config: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	for env, want := range map[string]string{"OA_SCAN_LICENSES": "true", "OA_SCAN_CHART_IMAGES": "true", "OA_SCAN_CHART_CONFIG": "true"} {
		if values[env] != want {
			t.Errorf("%s = %q, want %q", env, values[env], want)
		}
	}
}
