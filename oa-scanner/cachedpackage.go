package main

// Packages of proxy repositories. OpenArtifact lists a cached upstream file
// with its path as the name and without a version, so the package it holds has
// to be read from that path.

import (
	"path"
	"regexp"
	"strings"
)

// cachedPackageParsers read the package name and version from the path of a
// cached file, in the form OpenArtifact's scanners look packages up by. They
// report false for anything that is not a package: indexes, checksums,
// signatures and metadata.
var cachedPackageParsers = map[string]func(file string) (name, version string, ok bool){
	"apk":      cachedApk,
	"cargo":    cachedCrate,
	"composer": cachedComposerDist,
	"cran":     cachedCRANPackage,
	"deb":      cachedDeb,
	"go":       cachedGoModule,
	"helm":     cachedChart,
	"maven":    cachedMavenArtifact,
	"npm":      cachedNpmPackage,
	"nuget":    cachedNupkg,
	"pub":      cachedPubArchive,
	"pypi":     cachedPythonPackage,
	"rpm":      cachedRPM,
	"rubygems": cachedGem,
}

// cachedPackage returns the package the cached file of a proxy repository holds.
func cachedPackage(format, file string) (name, version string, ok bool) {
	parse := cachedPackageParsers[format]
	if parse == nil {
		return "", "", false
	}
	name, version, ok = parse(file)
	if !ok || name == "" || version == "" {
		return "", "", false
	}
	return name, version, true
}

// apkRe matches <name>-<version>[-r<release>]; the version starts with a digit.
var apkRe = regexp.MustCompile(`^(.+)-(\d[^-]*(?:-r\d+)?)$`)

// cachedApk parses <branch>/<repo>/<arch>/<name>-<version>-r<N>.apk. The source
// package, which Alpine files its advisories under, is not needed here:
// OpenArtifact reads it from the cached index of the directory.
func cachedApk(file string) (string, string, bool) {
	stem, ok := strings.CutSuffix(path.Base(file), ".apk")
	m := apkRe.FindStringSubmatch(stem)
	if !ok || strings.Count(file, "/") != 3 || m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// alpineReleaseRe matches the branches OpenArtifact reads an Alpine release from.
var alpineReleaseRe = regexp.MustCompile(`^(?:alpine-|v)?\d+\.\d+(?:\.\d+)?$`)

// alpineBranch returns the branch an apk listing row belongs to, which is the
// first element of its name for hosted ("<branch>/<repo>/<name>") and proxied
// packages, and whether it is an Alpine release. Advisories exist per release
// only: OpenArtifact fails every scan of another branch, such as edge.
func alpineBranch(name string) (branch string, release bool) {
	branch, _, _ = strings.Cut(name, "/")
	return branch, alpineReleaseRe.MatchString(branch)
}

// cachedComposerDist parses dists/<vendor>/<name>/<version>/<ref>.zip.
func cachedComposerDist(file string) (string, string, bool) {
	p := strings.Split(file, "/")
	n := len(p)
	// The name of a branch can contain slashes: dists/a/b/dev-fix/x/<ref>.zip.
	if n < 5 || p[0] != "dists" || path.Ext(file) != ".zip" {
		return "", "", false
	}
	return p[1] + "/" + p[2], strings.Join(p[3:n-1], "/"), true
}

// composerBranch reports whether a Composer version is a branch ("dev-main",
// "1.x-dev") and not a release. A branch has no place in the version order of
// the advisories: it would be reported with those of the oldest releases.
func composerBranch(version string) bool {
	v := strings.ToLower(version)
	return strings.HasPrefix(v, "dev-") || strings.HasSuffix(v, "-dev")
}

// cranTreeRe matches the directories of a CRAN repository that hold packages:
// sources, and binaries per platform and R version.
var cranTreeRe = regexp.MustCompile(`^(?:src/contrib|bin/windows/contrib/[^/]+|bin/macosx/(?:[^/]+/)?contrib/[^/]+)$`)

// cachedCRANPackage parses <tree>/<name>_<version>.<tar.gz|zip|tgz>.
func cachedCRANPackage(file string) (string, string, bool) {
	dir, base := path.Split(file)
	if !cranTreeRe.MatchString(strings.TrimSuffix(dir, "/")) {
		return "", "", false
	}
	for _, ext := range []string{".tar.gz", ".zip", ".tgz"} {
		if stem, ok := strings.CutSuffix(base, ext); ok {
			return strings.Cut(stem, "_")
		}
	}
	return "", "", false
}

// cachedPubArchive parses api/archives/<name>-<version>.tar.gz. A package name
// has no dashes, its version can.
func cachedPubArchive(file string) (string, string, bool) {
	stem, inArchives := strings.CutPrefix(file, "api/archives/")
	stem, ok := strings.CutSuffix(stem, ".tar.gz")
	name, version, found := strings.Cut(stem, "-")
	return name, version, inArchives && ok && found
}

// cachedCrate parses api/v1/crates/<crate>/<version>/download.
func cachedCrate(file string) (string, string, bool) {
	p := strings.Split(file, "/")
	if len(p) != 6 || strings.Join(p[:3], "/") != "api/v1/crates" || p[5] != "download" {
		return "", "", false
	}
	return p[3], p[4], true
}

// cachedDeb parses <dir>/<name>_<version>_<arch>.deb. Debian's pool leaves the
// epoch out of the file name; repositories that keep it write its colon as %3a.
func cachedDeb(file string) (string, string, bool) {
	stem, ok := strings.CutSuffix(path.Base(file), ".deb")
	p := strings.Split(stem, "_")
	if !ok || len(p) != 3 {
		return "", "", false
	}
	return p[0], strings.NewReplacer("%3a", ":", "%3A", ":").Replace(p[1]), true
}

// cachedRPM parses <dir>/<name>-<version>-<release>.<arch>.rpm into the name
// and "<version>-<release>". Source packages are not installed, so not scanned.
func cachedRPM(file string) (string, string, bool) {
	stem, ok := strings.CutSuffix(path.Base(file), ".rpm")
	dot := strings.LastIndexByte(stem, '.')
	if !ok || dot < 0 || stem[dot+1:] == "src" || stem[dot+1:] == "nosrc" {
		return "", "", false
	}
	stem = stem[:dot]
	release := strings.LastIndexByte(stem, '-')
	if release < 0 {
		return "", "", false
	}
	version := strings.LastIndexByte(stem[:release], '-')
	if version < 0 {
		return "", "", false
	}
	return stem[:version], stem[version+1:], true
}

// cachedGoModule parses <module>/@v/<version>.zip. The module proxy protocol
// writes an upper-case letter as "!" and the lower-case one.
func cachedGoModule(file string) (string, string, bool) {
	module, rest, found := strings.Cut(file, "/@v/")
	version, isZip := strings.CutSuffix(rest, ".zip")
	if !found || !isZip || strings.Contains(version, "/") {
		return "", "", false
	}
	return unescapeGo(module), unescapeGo(version), true
}

var goEscapeRe = regexp.MustCompile(`![a-z]`)

func unescapeGo(s string) string {
	return goEscapeRe.ReplaceAllStringFunc(s, func(m string) string { return strings.ToUpper(m[1:]) })
}

// chartRe matches <name>-<semantic version>.
var chartRe = regexp.MustCompile(`^(.+?)-(v?\d+\.\d+\.\d+(?:[-+].+)?)$`)

// cachedChart parses charts/[<dir>/]<name>-<version>.tgz.
func cachedChart(file string) (string, string, bool) {
	stem, ok := strings.CutSuffix(path.Base(file), ".tgz")
	m := chartRe.FindStringSubmatch(stem)
	if !ok || !strings.HasPrefix(file, "charts/") || m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// mavenArchives are the files that carry code. A .pom only describes a version:
// Maven reads the poms of many versions it never downloads.
var mavenArchives = map[string]bool{".jar": true, ".war": true, ".ear": true, ".aar": true, ".zip": true}

// cachedMavenArtifact parses <group path>/<artifact>/<version>/<artifact>-<…>.<ext>
// into "<group>:<artifact>" and the version.
func cachedMavenArtifact(file string) (string, string, bool) {
	p := strings.Split(file, "/")
	n := len(p)
	if n < 4 || !mavenArchives[path.Ext(file)] {
		return "", "", false
	}
	artifact, version := p[n-3], p[n-2]
	// The file of a snapshot has a timestamp in place of "SNAPSHOT".
	if !strings.HasPrefix(p[n-1], artifact+"-"+strings.TrimSuffix(version, "SNAPSHOT")) {
		return "", "", false
	}
	return strings.Join(p[:n-3], ".") + ":" + artifact, version, true
}

// cachedNpmPackage parses [@<scope>/]<name>/-/<name>-<version>.tgz.
func cachedNpmPackage(file string) (string, string, bool) {
	name, tarball, found := strings.Cut(file, "/-/")
	stem, isTarball := strings.CutSuffix(tarball, ".tgz")
	version, matches := strings.CutPrefix(stem, path.Base(name)+"-")
	return name, version, found && isTarball && matches
}

// cachedNupkg parses v3/package/<id>/<version>/<id>.<version>.nupkg.
func cachedNupkg(file string) (string, string, bool) {
	p := strings.Split(file, "/")
	if len(p) != 5 || p[0] != "v3" || p[1] != "package" || p[4] != p[2]+"."+p[3]+".nupkg" {
		return "", "", false
	}
	return p[2], p[3], true
}

var (
	pythonSeparatorRe = regexp.MustCompile(`[-_.]+`)
	pythonSdistRe     = regexp.MustCompile(`\.(?:tar\.gz|tar\.bz2|tar\.xz|tgz|zip)$`)
)

// normalizePython is the project name normalization of PEP 503.
func normalizePython(s string) string {
	return strings.ToLower(pythonSeparatorRe.ReplaceAllString(s, "-"))
}

// cachedPythonPackage parses files/<project>/<wheel or source distribution>.
func cachedPythonPackage(file string) (string, string, bool) {
	p := strings.Split(file, "/")
	if len(p) != 3 || p[0] != "files" {
		return "", "", false
	}
	project, dist := p[1], p[2]

	if stem, ok := strings.CutSuffix(dist, ".whl"); ok {
		// <name>-<version>[-<build>]-<python>-<abi>-<platform>
		tags := strings.Split(stem, "-")
		if len(tags) < 5 {
			return "", "", false
		}
		return project, tags[1], true
	}

	ext := pythonSdistRe.FindStringIndex(dist)
	if ext == nil {
		return "", "", false
	}
	// The project name can contain dashes: the version follows the whole name.
	stem := dist[:ext[0]]
	for i := range stem {
		if stem[i] == '-' && normalizePython(stem[:i]) == normalizePython(project) {
			return project, stem[i+1:], true
		}
	}
	return "", "", false
}

// gemRe matches <name>-<version>[-<platform>]; a platform starts with a letter.
var gemRe = regexp.MustCompile(`^(.+?)-(\d+(?:\.[0-9A-Za-z]+)*)(?:-[A-Za-z].*)?$`)

// cachedGem parses gems/<name>-<version>[-<platform>].gem.
func cachedGem(file string) (string, string, bool) {
	stem, ok := strings.CutSuffix(file, ".gem")
	stem, inGems := strings.CutPrefix(stem, "gems/")
	m := gemRe.FindStringSubmatch(stem)
	if !ok || !inGems || m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}
