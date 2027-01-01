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
	"strings"
	"sync/atomic"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

// buildDeb returns a deb with the control file, compressed as ext says, and a
// data member that must not be needed.
func buildDeb(t *testing.T, control, ext string) []byte {
	t.Helper()
	var packed bytes.Buffer
	var c io.WriteCloser
	var err error
	switch ext {
	case ".gz":
		c = gzip.NewWriter(&packed)
	case ".xz":
		c, err = xz.NewWriter(&packed)
	case ".zst":
		c, err = zstd.NewWriter(&packed)
	}
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(c)
	for _, f := range [][2]string{{"./md5sums", "x"}, {"./control", control}} {
		if err := tw.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1]))}); err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(tw, f[1])
	}
	_ = tw.Close()
	_ = c.Close()

	deb := bytes.NewBufferString("!<arch>\n")
	member := func(name string, body []byte) {
		fmt.Fprintf(deb, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", name, 0, 0, 0, "100644", len(body))
		deb.Write(body)
		if len(body)%2 == 1 {
			deb.WriteByte('\n')
		}
	}
	member("debian-binary", []byte("2.0\n"))
	member("control.tar"+ext, packed.Bytes())
	return deb.Bytes()
}

func TestReadDebHeader(t *testing.T) {
	tests := []struct {
		name, control, ext string
		want               packageID
	}{
		{"own source", "Package: curl\nVersion: 7.88.1-10\n", ".xz", packageID{"curl", "7.88.1-10"}},
		{"other source", "Package: libssl3\nSource: openssl\nVersion: 3.0.17-1~deb12u2\n", ".gz", packageID{"openssl", "3.0.17-1~deb12u2"}},
		{"epoch", "Package: vim-common\nSource: vim\nVersion: 2:9.0.1378-2\nDescription: a\n Source: no\n", ".zst", packageID{"vim", "2:9.0.1378-2"}},
		{"source version", "Package: libgcc-s1\nSource: gcc-12 (12.2.0-14)\nVersion: 12.2.0-14+b1\n", ".xz", packageID{"gcc-12", "12.2.0-14"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readDebHeader(bytes.NewReader(buildDeb(t, tt.control, tt.ext)))
			if err != nil || got != tt.want {
				t.Errorf("readDebHeader = %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}

	for _, bad := range []string{"", "<html>blocked</html>", "!<arch>\n", "!<arch>\n" + strings.Repeat("x", 60)} {
		if got, err := readDebHeader(strings.NewReader(bad)); err == nil {
			t.Errorf("readDebHeader(%q) = %+v, want an error", bad, got)
		}
	}
}

func TestTriggerScan_CachedDebUsesItsHeader(t *testing.T) {
	deb := buildDeb(t, "Package: libssl3\nSource: openssl\nVersion: 3.0.17-1~deb12u2\n", ".xz")
	var downloads, scans atomic.Int32
	var refuse atomic.Bool
	var body atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/repositories/debian/packages/row-1/download":
			if refuse.Load() {
				http.Error(rw, "blocked", http.StatusForbidden)
				return
			}
			downloads.Add(1)
			_, _ = rw.Write(deb)
		case "/api/v1/repositories/debian/vuln/scan":
			scans.Add(1)
			b, _ := io.ReadAll(r.Body)
			body.Store(string(b))
			writeJSON(rw, http.StatusOK, map[string]string{"id": "scan-1", "scan_status": "scanning"})
		default:
			http.NotFound(rw, r)
		}
	}))
	t.Cleanup(srv.Close)

	job, reason := scanJobFor("debian", PackageRow{ID: "row-1", Name: "pool/main/o/openssl/libssl3_3.0.17-1~deb12u2_amd64.deb", Format: "deb"})
	if reason != "" {
		t.Fatal(reason)
	}

	started := testutil.CaptureLog(t)
	w := newTestWorker(srv.URL)
	w.triggerScan(context.Background(), job)
	w.triggerScan(context.Background(), job)
	if want := "Scan started for debian/libssl3@3.0.17-1~deb12u2 (source package openssl@3.0.17-1~deb12u2)"; !strings.Contains(started.String(), want) {
		t.Errorf("log does not name the package and its source, want %q\n%s", want, started)
	}
	want := `{"artifact_id":"row-1","ecosystem":"deb","package_name":"openssl","package_version":"3.0.17-1~deb12u2"}`
	if body.Load() != want {
		t.Errorf("scan request = %v, want %s", body.Load(), want)
	}
	if downloads.Load() != 1 || scans.Load() != 2 {
		t.Errorf("downloads = %d, scans = %d; want the header read once for 2 scans", downloads.Load(), scans.Load())
	}

	// Without the header the result would be wrong: no scan is requested.
	buf := testutil.CaptureLog(t)
	refuse.Store(true)
	newTestWorker(srv.URL).triggerScan(context.Background(), job)
	if scans.Load() != 2 || !strings.Contains(buf.String(), "Scan skipped for debian/libssl3@") {
		t.Errorf("scans = %d, log:\n%s", scans.Load(), buf)
	}
}
