package main

// Helm charts. No advisories exist for charts, so there is nothing to look a
// chart's name and version up in. What can be checked is what it deploys:
//
//   - OA_SCAN_CHART_IMAGES renders a chart with its default values and scans
//     the container images it uses, in the OpenArtifact repository that has
//     them. The results are those of the images.
//   - OA_SCAN_CHART_CONFIG asks OpenArtifact to check the chart's own settings
//     with "trivy config". Only newer OpenArtifact versions can do that.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"go.yaml.in/yaml/v3"
	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/common/util"
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	chartutil "helm.sh/helm/v4/pkg/chart/v2/util"
	"helm.sh/helm/v4/pkg/engine"
)

const (
	// maxChartSize is the largest chart OpenArtifact stores.
	maxChartSize = 100 << 20
	// chartRenderTimeout bounds rendering one chart.
	chartRenderTimeout = 30 * time.Second
	// imageReposTTL is how long the list of docker repositories is reused.
	imageReposTTL = 5 * time.Minute
)

// scansCharts reports whether any chart scan is switched on.
func (w *ScannerWorker) scansCharts() bool { return w.cfg.ScanChartImages || w.cfg.ScanChartConfig }

// jobFor maps a package listing row to a chart scan, when switched on, or a
// vulnerability scan.
func (w *ScannerWorker) jobFor(repo string, row PackageRow) (ScanJob, string) {
	if w.scansCharts() && strings.EqualFold(row.Format, "helm") {
		return chartJobFor(repo, row)
	}
	return scanJobFor(repo, row)
}

// chartJobFor maps a package listing row of a helm repository to a chart scan.
// It returns a non-empty reason when the row is not a chart.
func chartJobFor(repo string, row PackageRow) (ScanJob, string) {
	job := ScanJob{Repo: repo, Name: row.Name, Version: row.Version, Ecosystem: "helm", ArtifactID: row.ID, Chart: true}
	if row.Version == "" {
		chart, version, ok := cachedPackage("helm", row.Name)
		if !ok {
			return ScanJob{}, "files without a package version (proxy indexes and metadata)"
		}
		job.Name, job.Version, job.Cached = chart, version, true
	}
	if row.ID == "" {
		return ScanJob{}, "charts without a listing id"
	}
	return job, ""
}

func (w *ScannerWorker) scanChart(ctx context.Context, job ScanJob) {
	if w.cfg.ScanChartConfig {
		w.scanChartConfig(ctx, job)
	}
	if w.cfg.ScanChartImages && ctx.Err() == nil {
		w.scanChartImages(ctx, job)
	}
}

// scanChartConfig requests the configuration check of a chart. An OpenArtifact
// that cannot do it refuses the first chart; the others are then left out until
// the next sweep.
func (w *ScannerWorker) scanChartConfig(ctx context.Context, job ScanJob) {
	if w.noChartConfig.Load() || w.recentlyScanned(ctx, job) {
		return
	}
	status, body, scanners, err := w.requestScan(ctx, job)
	if err != nil {
		logError("Scan trigger failed for %s: %v", job, err)
		return
	}
	if status == http.StatusBadRequest && strings.Contains(string(body), "not supported by the requested scanners") {
		w.noChartConfig.Store(true)
		logWarn("This OpenArtifact version cannot check the configuration of Helm charts: OA_SCAN_CHART_CONFIG has no effect until it is upgraded")
		return
	}
	w.reportScan(job, status, body, scanners)
}

// scanChartImages scans the images a chart deploys with its default values.
func (w *ScannerWorker) scanChartImages(ctx context.Context, job ScanJob) {
	if w.cfg.Registry == "" {
		if w.warnOnce("chart-images|registry") {
			logWarn("OA_SCAN_CHART_IMAGES needs OA_REGISTRY to find the images of a chart")
		}
		return
	}
	images, err := w.chartImages(ctx, job)
	if err != nil {
		logWarn("Images of chart %s not scanned: %v", job, err)
		return
	}
	if len(images) == 0 {
		logInfo("Chart %s deploys no images with its default values", job)
		return
	}
	repos, err := w.dockerRepos(ctx)
	if err != nil {
		logError("Images of chart %s not scanned: list repositories: %v", job, err)
		return
	}

	var found []ScanJob
	var missing []string
	for _, image := range images {
		if scan, ok := w.findImage(ctx, image, repos); ok {
			scan.SkipIfFresh = job.SkipIfFresh
			found = append(found, scan)
		} else {
			missing = append(missing, image)
		}
	}
	logInfo("Chart %s deploys %d images, %d of them in OpenArtifact", job, len(images), len(found))
	if len(missing) > 0 {
		logWarn("Images of chart %s not scanned, as no docker repository of OpenArtifact has them: %s", job, strings.Join(missing, ", "))
	}
	for _, scan := range found {
		if ctx.Err() != nil {
			return
		}
		if !w.isDenied(scan.Repo) {
			w.triggerScan(ctx, scan)
		}
	}
}

// chartImages downloads a chart and returns the images it deploys. Charts never
// change under their row id, so each is read once per run.
func (w *ScannerWorker) chartImages(ctx context.Context, job ScanJob) ([]string, error) {
	key := job.Repo + "|" + job.ArtifactID
	if images, ok := w.chartRefs.Load(key); ok {
		return images.([]string), nil
	}
	body, err := w.downloadPackage(ctx, job)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	images, err := renderedImages(ctx, io.LimitReader(body, maxChartSize))
	if err != nil {
		return nil, err
	}
	w.chartRefs.Store(key, images)
	return images, nil
}

// renderedImages renders a packaged chart like "helm template" and returns the
// images of the result, sorted.
func renderedImages(ctx context.Context, archive io.Reader) ([]string, error) {
	chart, err := loader.LoadArchive(archive)
	if err != nil {
		return nil, fmt.Errorf("read the chart: %w", err)
	}
	if err := chartutil.ProcessDependencies(chart, chart.Values); err != nil {
		return nil, fmt.Errorf("resolve the subcharts: %w", err)
	}
	release := common.ReleaseOptions{Name: "release", Namespace: "default", Revision: 1, IsInstall: true}
	// Without the schema check: a schema can refer to others on the network.
	values, err := util.ToRenderValuesWithSchemaValidation(chart, nil, release, common.DefaultCapabilities, true)
	if err != nil {
		return nil, fmt.Errorf("read the default values: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, chartRenderTimeout)
	defer cancel()
	files, err := engine.Engine{}.RenderWithContext(ctx, chart, values)
	if err != nil {
		return nil, fmt.Errorf("render the chart with its default values: %w", err)
	}

	images := map[string]bool{}
	for file, content := range files {
		if ext := path.Ext(file); ext != ".yaml" && ext != ".yml" {
			continue // NOTES.txt, helpers
		}
		docs := yaml.NewDecoder(strings.NewReader(content))
		for {
			var doc any
			err := docs.Decode(&doc)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", file, err)
			}
			collectImages(doc, images)
		}
	}
	out := make([]string, 0, len(images))
	for image := range images {
		out = append(out, image)
	}
	slices.Sort(out)
	return out, nil
}

// collectImages adds the value of every "image" key in a manifest that is an
// image reference: containers, and custom resources such as Prometheus.
func collectImages(node any, images map[string]bool) {
	switch n := node.(type) {
	case []any:
		for _, item := range n {
			collectImages(item, images)
		}
	case map[string]any:
		for key, value := range n {
			if image, ok := value.(string); ok && key == "image" {
				if _, err := name.ParseReference(image); err == nil {
					images[image] = true
				}
				continue
			}
			collectImages(value, images)
		}
	}
}

// imageRepos caches the docker repositories of OpenArtifact.
type imageRepos struct {
	mu     sync.Mutex
	repos  []Repository
	readAt time.Time
}

// dockerRepos lists the docker repositories images are looked for in, hosted
// ones first: only those can hold an SBOM oa-scanner generated.
func (w *ScannerWorker) dockerRepos(ctx context.Context) ([]Repository, error) {
	c := &w.imageRepos
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.readAt.IsZero() && time.Since(c.readAt) < imageReposTTL {
		return c.repos, nil
	}
	all, err := w.listRepositories(ctx)
	if err != nil {
		return nil, err
	}
	var hosted, proxies []Repository
	for _, r := range all {
		switch {
		case !strings.EqualFold(r.Format, "docker") || w.cfg.ExcludeRepos[r.Name]:
		case strings.EqualFold(r.RepoType, "proxy"):
			proxies = append(proxies, r)
		case !strings.EqualFold(r.RepoType, "group"):
			hosted = append(hosted, r)
		}
	}
	c.repos, c.readAt = append(hosted, proxies...), time.Now()
	return c.repos, nil
}

// findImage looks an image of a chart up in the docker repositories and returns
// its scan. Asking a proxy for an image makes it fetch the manifest.
func (w *ScannerWorker) findImage(ctx context.Context, image string, repos []Repository) (ScanJob, bool) {
	ref, err := name.ParseReference(image)
	if err != nil {
		return ScanJob{}, false
	}
	for _, r := range repos {
		for _, p := range w.imagePaths(ref.Context(), r) {
			repo, err := w.parseRepo(w.cfg.Registry + "/" + r.Name + "/" + p)
			if err != nil {
				continue
			}
			var target name.Reference = repo.Tag(ref.Identifier())
			if strings.HasPrefix(ref.Identifier(), "sha256:") {
				target = repo.Digest(ref.Identifier())
			}
			desc, err := remote.Head(target, w.remoteOpts(ctx)...)
			if err != nil {
				w.debugf("chart: %s is not at %s: %v", image, target, err)
				continue
			}
			return ScanJob{Repo: r.Name, Name: p, Version: ref.Identifier(), Ecosystem: "docker", ArtifactID: desc.Digest.String(), ImagePath: p}, true
		}
	}
	return ScanJob{}, false
}

// imagePaths returns the paths an image of a chart can have in repository r: in
// a proxy of its registry the path below the upstream, in a hosted repository
// its path with or without the registry it was copied from.
func (w *ScannerWorker) imagePaths(image name.Repository, r Repository) []string {
	full := image.RepositoryStr()
	if image.RegistryStr() == w.cfg.Registry { // the chart already points to OpenArtifact
		if p, ok := strings.CutPrefix(full, r.Name+"/"); ok {
			return []string{p}
		}
		return nil
	}
	if strings.EqualFold(r.RepoType, "proxy") {
		const probe = "a/b"
		upstream, err := upstreamImageRepo(r.UpstreamURL, probe)
		if err != nil {
			return nil
		}
		at, err := name.NewRepository(upstream)
		if err != nil || at.RegistryStr() != image.RegistryStr() {
			return nil
		}
		if p, ok := strings.CutPrefix(full, strings.TrimSuffix(at.RepositoryStr(), probe)); ok {
			return []string{p}
		}
		return nil
	}
	if image.RegistryStr() != name.DefaultRegistry {
		return []string{full, image.RegistryStr() + "/" + full}
	}
	paths := []string{full, "docker.io/" + full}
	if short, ok := strings.CutPrefix(full, "library/"); ok { // nginx is library/nginx
		paths = append(paths, short, "docker.io/"+short)
	}
	return paths
}
