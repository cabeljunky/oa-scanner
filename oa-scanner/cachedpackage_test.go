package main

import (
	"context"
	"testing"
)

func TestCachedPackage(t *testing.T) {
	tests := []struct {
		format, file  string
		name, version string // empty: not a package
	}{
		{"cargo", "api/v1/crates/time/0.1.43/download", "time", "0.1.43"},
		{"cargo", "index/ti/me/time", "", ""},
		{"cargo", "config.json", "", ""},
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
