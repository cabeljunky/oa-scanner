package main

// Advisories for deb and rpm packages can only be matched with facts that the
// file name of a cached package leaves out: the epoch of the version (without
// it every fixed release looks older than its fix) and, for a deb, the source
// package, which Debian and Ubuntu file their advisories under. Both are in the
// header at the start of the package file.

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/sassoftware/go-rpmutils"
	"github.com/ulikunitz/xz"
)

// maxPackageHeader bounds what is read of a package to find its header.
const maxPackageHeader = 64 << 20

// packageID is what the advisories of a package are looked up by.
type packageID struct{ name, version string }

// headerReaders read the packageID from the start of a package file.
var headerReaders = map[string]func(io.Reader) (packageID, error){
	"deb": readDebHeader,
	"rpm": readRPMHeader,
}

// identifyCached replaces the name and version of a cached deb or rpm with
// those in its header. Files never change under their row id, so each is read
// once per run. Other jobs are returned as they are.
func (w *ScannerWorker) identifyCached(ctx context.Context, job ScanJob) (ScanJob, error) {
	read := headerReaders[job.Ecosystem]
	if !job.Cached || read == nil {
		return job, nil
	}

	key := job.Repo + "|" + job.ArtifactID
	id, known := w.cachedIDs.Load(key)
	if !known {
		fresh, err := w.readPackageHeader(ctx, job, read)
		if err != nil {
			return job, err
		}
		w.cachedIDs.Store(key, fresh)
		id = fresh
	}

	pkg := id.(packageID)
	w.debugf("scan: %s is looked up as %s@%s (from the package header)", job, pkg.name, pkg.version)
	if pkg.name != job.Name {
		job.File = job.Name + "@" + job.Version
	}
	job.Name, job.Version = pkg.name, pkg.version
	return job, nil
}

// readPackageHeader downloads the start of a cached package.
func (w *ScannerWorker) readPackageHeader(ctx context.Context, job ScanJob, read func(io.Reader) (packageID, error)) (packageID, error) {
	body, err := w.downloadPackage(ctx, job)
	if err != nil {
		return packageID{}, err
	}
	defer func() { _ = body.Close() }()

	id, err := read(bufio.NewReader(io.LimitReader(body, maxPackageHeader)))
	if err != nil {
		return packageID{}, fmt.Errorf("read the package header: %w", err)
	}
	if id.name == "" || id.version == "" {
		return packageID{}, errors.New("the package header has no name or version")
	}
	return id, nil
}

// downloadPackage opens the file of job. It uses the download of the API, which
// does not count as use of the proxy's cache.
func (w *ScannerWorker) downloadPackage(ctx context.Context, job ScanJob) (io.ReadCloser, error) {
	reqURL := fmt.Sprintf("%s/api/v1/repositories/%s/packages/%s/download", w.cfg.BaseURL, url.PathEscape(job.Repo), url.PathEscape(job.ArtifactID))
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
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("package download returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return resp.Body, nil
}

// readRPMHeader returns the name and "[<epoch>:]<version>-<release>" of an rpm.
func readRPMHeader(r io.Reader) (packageID, error) {
	header, err := rpmutils.ReadHeader(r)
	if err != nil {
		return packageID{}, err
	}
	nevra, err := header.GetNEVRA()
	if err != nil {
		return packageID{}, err
	}
	version := nevra.Version + "-" + nevra.Release
	if nevra.Epoch != "" && nevra.Epoch != "0" {
		version = nevra.Epoch + ":" + version
	}
	return packageID{nevra.Name, version}, nil
}

// readDebHeader returns the source package of a deb and its version. A deb is
// an ar archive whose second member is a tarball with the control file.
func readDebHeader(r io.Reader) (packageID, error) {
	magic := make([]byte, 8)
	if _, err := io.ReadFull(r, magic); err != nil {
		return packageID{}, err
	}
	if string(magic) != "!<arch>\n" {
		return packageID{}, errors.New("not a deb package")
	}

	for {
		// name[16] mtime[12] uid[6] gid[6] mode[8] size[10] end[2]
		head := make([]byte, 60)
		if _, err := io.ReadFull(r, head); err != nil {
			return packageID{}, fmt.Errorf("no control archive: %w", err)
		}
		size, err := strconv.ParseInt(strings.TrimSpace(string(head[48:58])), 10, 64)
		if err != nil || size < 0 {
			return packageID{}, errors.New("malformed deb archive")
		}
		member := strings.TrimSuffix(strings.TrimSpace(string(head[:16])), "/")
		if strings.HasPrefix(member, "control.tar") {
			return readControlArchive(io.LimitReader(r, size), strings.TrimPrefix(member, "control.tar"))
		}
		if _, err := io.CopyN(io.Discard, r, size+size%2); err != nil { // members are 2-byte aligned
			return packageID{}, err
		}
	}
}

func readControlArchive(r io.Reader, compression string) (packageID, error) {
	switch compression {
	case "":
	case ".gz":
		gz, err := gzip.NewReader(r)
		if err != nil {
			return packageID{}, err
		}
		r = gz
	case ".xz":
		x, err := xz.NewReader(r)
		if err != nil {
			return packageID{}, err
		}
		r = x
	case ".zst":
		z, err := zstd.NewReader(r, zstd.WithDecoderMaxMemory(maxPackageHeader))
		if err != nil {
			return packageID{}, err
		}
		defer z.Close()
		r = z
	default:
		return packageID{}, fmt.Errorf("unknown compression %q of the control archive", compression)
	}

	files := tar.NewReader(io.LimitReader(r, maxPackageHeader))
	for {
		f, err := files.Next()
		if err != nil {
			return packageID{}, fmt.Errorf("no control file: %w", err)
		}
		if strings.TrimPrefix(f.Name, "./") == "control" {
			return parseControl(files)
		}
	}
}

// parseControl reads the source package from a control file. "Source" is only
// there when it differs from the package, as "name" or "name (version)".
func parseControl(r io.Reader) (packageID, error) {
	fields := map[string]string{}
	lines := bufio.NewScanner(r)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		key, value, found := strings.Cut(lines.Text(), ":")
		if found && !strings.HasPrefix(key, " ") && !strings.HasPrefix(key, "\t") {
			fields[strings.ToLower(key)] = strings.TrimSpace(value)
		}
	}
	if err := lines.Err(); err != nil {
		return packageID{}, err
	}

	id := packageID{fields["package"], fields["version"]}
	source, version, hasVersion := strings.Cut(fields["source"], "(")
	if source = strings.TrimSpace(source); source != "" {
		id.name = source
	}
	if hasVersion {
		id.version = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(version), ")"))
	}
	return id, nil
}
