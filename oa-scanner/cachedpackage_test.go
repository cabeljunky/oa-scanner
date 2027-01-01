package main

import (
	"context"
	"fmt"
	"oa-scanner/internal/testutil"
	"strings"
	"testing"
)

func TestCachedPackage(t *testing.T) {
	tests := []struct {
		format, file  string
		name, version string // empty: not a package
	}{
		{"apk", "v3.18/main/x86_64/libssl3-3.1.0-r0.apk", "libssl3", "3.1.0-r0"},
		{"apk", "v3.20/community/aarch64/py3-foo-2-bar-1.2_rc1-r10.apk", "py3-foo-2-bar", "1.2_rc1-r10"},
		{"apk", "v3.18/main/x86_64/APKINDEX.tar.gz", "", ""},
		{"apk", "libssl3-3.1.0-r0.apk", "", ""},
		{"cargo", "api/v1/crates/time/0.1.43/download", "time", "0.1.43"},
		{"cargo", "index/ti/me/time", "", ""},
		{"cargo", "config.json", "", ""},
		{"composer", "dists/symfony/http-kernel/v5.4.0/0a1b2c.zip", "symfony/http-kernel", "v5.4.0"},
		{"composer", "dists/a/b/dev-fix/login/0a1b2c.zip", "a/b", "dev-fix/login"},
		{"composer", "p2/symfony/http-kernel.json", "", ""},
		{"composer", "p2/symfony/http-kernel~dev.json", "", ""},
		{"cran", "src/contrib/commonmark_1.7.tar.gz", "commonmark", "1.7"},
		{"cran", "src/contrib/data.table_1.14-2.tar.gz", "data.table", "1.14-2"},
		{"cran", "bin/windows/contrib/4.4/readxl_1.0.0.zip", "readxl", "1.0.0"},
		{"cran", "bin/macosx/big-sur-arm64/contrib/4.4/readxl_1.0.0.tgz", "readxl", "1.0.0"},
		{"cran", "src/contrib/PACKAGES.gz", "", ""},
		{"cran", "src/contrib/Archive/commonmark/", "", ""},
		{"deb", "pool/main/c/curl/curl_7.88.1-10+deb12u15_amd64.deb", "curl", "7.88.1-10+deb12u15"},
		{"deb", "pool/main/t/tzdata/tzdata_2024b-0+deb12u1_all.deb", "tzdata", "2024b-0+deb12u1"},
		{"deb", "docker-ce_5%3a27.0.1-1~debian.12~bookworm_amd64.deb", "docker-ce", "5:27.0.1-1~debian.12~bookworm"},
		{"deb", "dists/bookworm/InRelease", "", ""},
		{"deb", "dists/bookworm/main/binary-amd64/Packages.xz", "", ""},
		{"deb", "pool/main/c/curl/curl_7.88.1-10.dsc", "", ""},
		{"go", "golang.org/x/text/@v/v0.3.5.zip", "golang.org/x/text", "v0.3.5"},
		{"go", "github.com/!burnt!sushi/toml/@v/v1.0.0.zip", "github.com/BurntSushi/toml", "v1.0.0"},
		{"go", "golang.org/x/text/@v/v0.3.5.mod", "", ""},
		{"go", "golang.org/x/text/@v/list", "", ""},
		{"helm", "charts/cert-manager-v1.14.2.tgz", "cert-manager", "v1.14.2"},
		{"helm", "charts/x/redis-ha-4.0.0-rc.1.tgz", "redis-ha", "4.0.0-rc.1"},
		{"helm", "index.yaml", "", ""},
		{"maven", "org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar", "org.apache.logging.log4j:log4j-core", "2.14.1"},
		{"maven", "com/x/app/1.0-SNAPSHOT/app-1.0-20240102.030405-1.jar", "com.x:app", "1.0-SNAPSHOT"},
		{"maven", "commons-io/commons-io/2.6/commons-io-2.6.pom", "", ""},
		{"maven", "commons-io/commons-io/2.6/commons-io-2.6.jar.sha1", "", ""},
		{"maven", "commons-io/commons-io/maven-metadata.xml", "", ""},
		{"npm", "lodash/-/lodash-4.17.20.tgz", "lodash", "4.17.20"},
		{"npm", "@babel/core/-/core-7.0.0-beta.1.tgz", "@babel/core", "7.0.0-beta.1"},
		{"npm", "lodash", "", ""},
		{"nuget", "v3/package/newtonsoft.json/12.0.3/newtonsoft.json.12.0.3.nupkg", "newtonsoft.json", "12.0.3"},
		{"nuget", "v3/registration/newtonsoft.json/12.0.3.json", "", ""},
		{"nuget", "v3/index.json", "", ""},
		{"pypi", "files/jinja2/Jinja2-2.11.2-py2.py3-none-any.whl", "jinja2", "2.11.2"},
		{"pypi", "files/ruamel-yaml/ruamel.yaml-0.17.21.tar.gz", "ruamel-yaml", "0.17.21"},
		{"pypi", "files/python-dateutil/python-dateutil-2.8.2.tar.gz", "python-dateutil", "2.8.2"},
		{"pypi", "files/jinja2/Jinja2-2.11.2-py2.py3-none-any.whl.metadata", "", ""},
		{"pypi", "simple/jinja2/", "", ""},
		{"pub", "api/archives/http-0.13.2.tar.gz", "http", "0.13.2"},
		{"pub", "api/archives/flutter_lints-3.0.0-beta.1+2.tar.gz", "flutter_lints", "3.0.0-beta.1+2"},
		{"pub", "api/packages/http", "", ""},
		{"rpm", "Packages/o/openssl-libs-3.5.10-1.el9_9.x86_64.rpm", "openssl-libs", "3.5.10-1.el9_9"},
		{"rpm", "Packages/o/openssl-3.5.10-1.el9_9.src.rpm", "", ""},
		{"rpm", "repodata/repomd.xml", "", ""},
		{"rubygems", "gems/rack-2.2.3.gem", "rack", "2.2.3"},
		{"rubygems", "gems/nokogiri-1.13.0-x86_64-linux.gem", "nokogiri", "1.13.0"},
		{"rubygems", "gems/aws-sdk-s3-1.114.0.gem", "aws-sdk-s3", "1.114.0"},
		{"rubygems", "info/rack", "", ""},
		{"raw", "a/b-1.0.zip", "", ""},
		{"deb", "", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.format+" "+tt.file, func(t *testing.T) {
			name, version, ok := cachedPackage(tt.format, tt.file)
			if name != tt.name || version != tt.version || ok != (tt.name != "") {
				t.Errorf("cachedPackage = %q, %q, %v; want %q, %q", name, version, ok, tt.name, tt.version)
			}
		})
	}
}

// Every format the scanner handles must be readable from a proxy's cache;
// docker images are found by their manifest digest instead.
func TestCachedPackage_CoversScannableFormats(t *testing.T) {
	for format := range scannableEcosystems {
		if cachedPackageParsers[format] == nil {
			t.Errorf("no cached package parser for %s", format)
		}
	}
}

func TestEnqueueRepo_ProxyPackages(t *testing.T) {
	oa := newFakeOA(t)
	oa.packages["debian"] = []map[string]string{
		{"id": "row-index", "name": "dists/bookworm/InRelease", "version": "", "format": "deb"},
		{"id": "row-curl", "name": "pool/main/c/curl/curl_7.88.1-10+deb12u15_amd64.deb", "version": "", "format": "deb"},
		{"id": "row-curl-arm", "name": "pool/main/c/curl/curl_7.88.1-10+deb12u15_arm64.deb", "version": "", "format": "deb"},
	}
	w := newTestWorker(oa.srv.URL)
	w.queue = make(chan ScanJob, 10)
	w.enqueueRepo(context.Background(), "debian")

	if len(w.queue) != 1 {
		t.Fatalf("queued %d scans, want one for the version", len(w.queue))
	}
	want := ScanJob{Repo: "debian", Name: "curl", Version: "7.88.1-10+deb12u15", Ecosystem: "deb", ArtifactID: "row-curl", Cached: true}
	if got := <-w.queue; got != want {
		t.Errorf("job = %+v, want %+v", got, want)
	}
}

func TestEnqueueRepo_ApkPerRelease(t *testing.T) {
	buf := testutil.CaptureLog(t)
	oa := newFakeOA(t)
	for id, file := range []string{
		"v3.20/main/x86_64/busybox-1.36.1-r29.apk",
		"v3.20/main/aarch64/busybox-1.36.1-r29.apk", // same release: one scan
		"v3.21/main/x86_64/busybox-1.36.1-r29.apk",  // other release, other advisories
		"edge/main/x86_64/busybox-1.36.1-r29.apk",
		"v3.20/main/x86_64/APKINDEX.tar.gz",
	} {
		oa.packages["alpine"] = append(oa.packages["alpine"], map[string]string{"id": fmt.Sprint("row-", id), "name": file, "version": "", "format": "apk"})
	}
	w := newTestWorker(oa.srv.URL)
	w.queue = make(chan ScanJob, 10)
	w.enqueueRepo(context.Background(), "alpine")

	var got []string
	for len(w.queue) > 0 {
		job := <-w.queue
		got = append(got, job.ArtifactID+" "+job.String())
	}
	if want := "[row-0 alpine/busybox@1.36.1-r29 [v3.20] row-2 alpine/busybox@1.36.1-r29 [v3.21]]"; fmt.Sprint(got) != want {
		t.Errorf("queued %v, want %s", got, want)
	}
	if !strings.Contains(buf.String(), "1 apk packages outside an Alpine release") {
		t.Errorf("edge is not reported\n%s", buf)
	}
}

// Hosted rows have a version of their own, and an apk its branch in the name.
func TestScanJobFor_ReleasesOnly(t *testing.T) {
	tests := []struct {
		row  PackageRow
		scan bool
	}{
		{PackageRow{Name: "v3.20/main/busybox", Version: "1.36.1-r29", Format: "apk"}, true},
		{PackageRow{Name: "edge/main/busybox", Version: "1.36.1-r29", Format: "apk"}, false},
		{PackageRow{Name: "acme/app", Version: "v1.0.0-RC1", Format: "composer"}, true},
		{PackageRow{Name: "acme/app", Version: "dev-main", Format: "composer"}, false},
		{PackageRow{Name: "dists/acme/app/1.x-dev/0a1b.zip", Format: "composer"}, false},
	}
	for _, tt := range tests {
		if _, reason := scanJobFor("r", tt.row); (reason == "") != tt.scan {
			t.Errorf("%s@%s: reason %q, want scan = %v", tt.row.Name, tt.row.Version, reason, tt.scan)
		}
	}
}
