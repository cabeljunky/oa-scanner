# oa-scanner

An extension for [OpenArtifact](https://openartifact.github.io/) that triggers
vulnerability scans for the packages stored in your repositories.

OpenArtifact never scans on upload: scans are started through its API. oa-scanner
does that for you:

- **On a schedule** – cron expression (`OA_SCAN_CRON`, default every 6 hours; `OA_SCAN_CRON_ENABLED=false` turns it off)
- **On startup** – one full sweep when the process starts (`OA_SCAN_ON_STARTUP`).
  Artifacts that OpenArtifact already scanned (status `completed`, same scanners)
  after the last scheduled `OA_SCAN_CRON` run are skipped, so a restart does not
  scan every image again. With the cron scan off, the startup sweep scans everything
- **On request** – `POST /scan` (all repositories) or `POST /scan?repo=<name>`
- **On upload** – `POST /webhook` receives OpenArtifact webhook events and scans the new package

Only one sweep runs at a time; a request that arrives while a sweep is running gets `409 Conflict`.

## What gets scanned

For every repository, oa-scanner reads the package listing and sends one
[`VulnScanRequest`](https://github.com/openartifact/openartifact/blob/main/docs/reference/api/schemas.md#vulnscanrequest)
per artifact to `POST /api/v1/repositories/{name}/vuln/scan`:

| Repository format | Request | Notes |
|---|---|---|
| `apk`, `cargo`, `composer`, `cran`, `deb`, `go`, `maven`, `npm`, `nuget`, `pub`, `pypi`, `rpm`, `rubygems` | `artifact_id` = listing row id, `ecosystem` = format, `package_name`, `package_version` | One scan per name@version; extra files of the same version (jar + pom, …) are not scanned twice. An `apk` is scanned once per Alpine release, because the advisories differ. Composer branches (`dev-main`) and apk packages outside a release (`edge`) are skipped: there are no advisories for them |
| `docker` | `ecosystem: docker`, `artifact_id` = manifest digest (`sha256:…`) | OpenArtifact scans the packages of the image's **SBOM**. Layer blobs (`<image>/blobs/sha256:…`) are skipped; tags pointing to the same manifest are scanned once. An image pushed without an SBOM answers `422 no_sbom`, which is logged as a warning. |
| `helm` | – | Skipped unless a chart option is on: there are no advisories for charts. oa-scanner can scan the images a chart deploys and its settings, see [Helm charts](#helm-charts) |
| anything else (`raw`, `terraform`, …) | – | Skipped: not supported by OpenArtifact's scanners |

Each repository sweep logs a summary, e.g.
`[INFO]  [dhi-io] Queued 3 scans, skipped 104 docker layer blobs (the image is scanned via its manifest)`.

Webhook events only carry repository, name and version. The worker looks the
package up in the listing (`?package_name=`) to resolve its id or digest before requesting the scan.

### Packages in proxy repositories

OpenArtifact lists a cached file of a proxy repository with its upstream path as
the name and without a version. oa-scanner reads the package from that path, for
example `pool/main/c/curl/curl_7.88.1-10_amd64.deb`. Only packages that were
downloaded through the proxy are in its cache, so only those are scanned. Package
indexes, metadata and Maven `.pom` files are skipped.

For `deb` and `rpm` the path is not enough: it leaves out the epoch of the
version and, for a `deb`, the source package that Debian and Ubuntu file their
advisories under. oa-scanner reads both from the start of the cached file, once
per package and run. OpenArtifact names a scan after the package that was looked
up, so it shows the result of `libssl3` as `openssl`; the oa-scanner log names both:
`debian/libssl3@3.0.17-1~deb12u2 (source package openssl@3.0.17-1~deb12u2)`. Reading
the file needs the `read` permission that listing the repository needs too. A file
that cannot be read, for example because it is quarantined, is skipped with a
warning, because its name alone would give a wrong result.

For `apk`, OpenArtifact (0.34.0 or later) finds the Alpine release in the path and
the source package in the cached `APKINDEX.tar.gz` of the same directory.

### Multi-platform images

A tag often points to an image index with one image per platform. SBOMs,
attestations and vulnerabilities are per platform, so oa-scanner scans each
platform manifest as its own artifact:

```
[INFO]  your-software-repo/bitbetter/api@2026.11.0 is a multi-platform image: scanning 2 platforms (linux/amd64, linux/arm64/v8)
[INFO]  Scan started for your-software-repo/bitbetter/api@2026.11.0 [linux/amd64] -> HTTP 200 (…)
[INFO]  Scan started for your-software-repo/bitbetter/api@2026.11.0 [linux/arm64/v8] -> HTTP 200 (…)
```

- Each platform gets its own origin check, SBOM (attached to the platform's
  digest) and scan. The index itself is also checked at the origin, because
  publishers often sign and attest the index.
- **The index is scanned too.** OpenArtifact keys SBOMs and scan results by
  manifest digest and shows a tag with its index digest. Platform results alone
  never show up on the tag. After the platforms, oa-scanner scans the index.
  If the index has no SBOM, oa-scanner attaches one built from the platforms' SBOMs
  (the document itself for one platform, else the union of their components as
  CycloneDX), so the tag shows an SBOM and vulnerabilities.
- `OA_PLATFORMS` selects the platforms: `all` (default) or a list such as
  `linux/amd64,linux/arm64`. A variant (`linux/arm64/v8`) matches when it is given.
  An image without any selected platform is skipped with a warning.
- BuildKit attestation manifests (`unknown/unknown`) are not platforms and are not scanned.
  Their content is used, see [BuildKit SBOM and provenance](#buildkit-sbom-and-provenance).
- A platform digest is scanned once per sweep, even when the package listing
  also holds it as its own row.
- Of an image in a **proxy** repository only the platforms that were pulled through
  the proxy are scanned, see [Images in proxy repositories](#images-in-proxy-repositories).
- To inspect an index, oa-scanner reads it from the OpenArtifact registry
  (`OA_REGISTRY`). If that fails, the image is scanned as one artifact, as before.

### BuildKit SBOM and provenance

`docker buildx build --sbom=true --provenance=true` stores the SBOM (SPDX) and
SLSA provenance of each platform in an **attestation manifest inside the image
index**. OpenArtifact does not read those: it indexes only cosign tags and OCI
referrers. Without help, such an image shows no SBOM and no provenance, and its
scan answers `422 no_sbom`.

With `OA_SBOM_BUILDKIT=true` (default), oa-scanner re-publishes them in hosted
repositories as **OCI referrers**. No tag is added and the image is not changed:

- the SBOM as a bare `application/spdx+json` (or CycloneDX) referrer of the
  platform manifest. OpenArtifact ingests it as the platform's SBOM, so the scan
  uses BuildKit's SBOM and syft is not run;
- every statement (SBOM and provenance) as an in-toto statement in a DSSE
  envelope (`application/vnd.dsse.envelope.v1+json`), on the platform manifest
  **and on the index**. OpenArtifact lists only envelope referrers as
  attachments, and the image page shows the attachments of the tag's manifest
  (the index), so this is what makes them appear in its *Attestations* tab.
  BuildKit does not sign, so OpenArtifact lists them as **not verified**. Sign
  your builds (cosign, Chains) for verified provenance.

What OpenArtifact's image page shows for a docker tag:

| Tab | Shows | Result |
|---|---|---|
| *Attestations* | attachments of the index digest | ✓ SBOM and provenance (not verified) |
| *SBOM* | only SBOM reports keyed by a file id of the version | ✗ image SBOMs are keyed by digest, so they are never listed. They are stored: `GET /api/v1/repositories/{repo}/sbom` |
| *Security* | only scans keyed by a file id of the version | ✗ image scans are keyed by digest. See the repository's *Security* page, `GET …/vuln/scans`, or `GET /api/v1/repositories/{repo}/gate?digest=` |

The last two are limits of OpenArtifact's UI for container images, not
something an SBOM pushed from outside can change.

```
[INFO]  Published the BuildKit sbom of at-software/openartifact/oa-scanner@20261214-2 [linux/amd64] as OCI referrers: SBOM of sha256:dbac3a369a61 (…), attestation of sha256:dbac3a369a61 (…), attestation of sha256:425f122de0fe (…)
[INFO]  Published the BuildKit provenance of at-software/openartifact/oa-scanner@20261214-2 [linux/amd64] as OCI referrers: attestation of sha256:dbac3a369a61 (…), attestation of sha256:425f122de0fe (…)
[INFO]  Scan started for at-software/openartifact/oa-scanner@20261214-2 [linux/amd64] -> HTTP 200 (…)
[INFO]  Attached SBOM to at-software/openartifact/oa-scanner@20261214-2 (index sha256:829a…, from the SBOMs of 1 platforms) as OCI referrer sha256:…
[INFO]  Scan started for at-software/openartifact/oa-scanner@20261214-2 -> HTTP 200 (…)
```

Referrers are content-addressed, so a later sweep finds them already in place and
pushes nothing. Upload webhooks for the manifests inside an index (platforms,
attestation manifests, referrers) are not listed as packages. They are handled
with the tag and logged at debug level.

### Images without an SBOM

OpenArtifact scans a container image from the SBOM stored with it. An image pushed
without one answers `422 no_sbom`:

```
[WARN]  Scan skipped for your-software-repo/your-software-repo/bitbetter/api@2026.11.0 -> HTTP 422: {"error":"the image has no SBOM; …","code":"no_sbom"} (push the image with an SBOM, or set OA_GENERATE_SBOM=true)
```

With `OA_GENERATE_SBOM=true`, oa-scanner creates the SBOM. It tries the
generators in the order of `OA_SBOM_GENERATORS` (default `openartifact,syft`)
and moves on to the next one when a generator fails, returns an empty SBOM, or
the scan still has no SBOM afterwards.

**1. OpenArtifact** (`openartifact`)

1. `POST …/sbom/generate` with the package-listing row id and format `cyclonedx`.
2. It waits for the report to show up in `GET …/sbom`, because generation runs in the background.
3. If the report has components, `POST …/sbom/{id}/attach` signs it and attaches
   it to the image as an OCI referrer. The scan is then requested again.

For docker images OpenArtifact does not read the image. Its components come only
from the artifact's `dependencies` property, so the report is often empty. An
empty report is not attached, because a scan of an SBOM without packages fails,
and syft is used. Attaching needs OpenArtifact's signing key: without
`OPENARTIFACT_SECRET_KEY` it answers `409`, which is logged with a hint.

**2. syft** (`syft`)

1. It pulls the image by digest from the OpenArtifact registry
   (`<OA_REGISTRY>/<repo>/<image>@sha256:…`).
2. It catalogs the image with [syft](https://github.com/anchore/syft) into a
   CycloneDX JSON SBOM: OS packages (deb, rpm), language packages, binaries.
3. It hands the SBOM to OpenArtifact **without pushing anything** when it can:
   the components (name, version, purl) are merged into the artifact's
   `dependencies` property, and OpenArtifact generates, signs and attaches the
   SBOM itself (`sbom/generate` + `attach`).
4. Only when that isn't possible is the SBOM pushed as an **OCI referrer** of
   the image digest (an OCI 1.1 manifest with `subject`, no tag), which
   OpenArtifact ingests on push. This is the case when:
   - the components don't fit, because an OpenArtifact property value holds at
     most **4096 bytes** (about 50 components, so in practice only small images
     such as distroless or static binaries);
   - the job is one platform of a multi-platform image (OpenArtifact attaches to
     the tag's index);
   - attaching fails (e.g. no `OPENARTIFACT_SECRET_KEY`).

   Set `OA_SBOM_PUSH=false` to never push. Those images then stay without an SBOM.
5. It requests the vulnerability scan again, with up to 5 attempts while
   OpenArtifact ingests the SBOM.

The `dependencies` property keeps any entries that were already there. If the
OpenArtifact route fails, the property is restored to its previous value.

```
[INFO]  Generating SBOM with OpenArtifact for your-software-repo/your-software-repo/bitbetter/api@2026.11.0 (artifact 6f1c…)
[INFO]  OpenArtifact generated an SBOM without components for … (for images it only lists the artifact's dependencies property); not attached
[INFO]  Generating SBOM with syft for … (openartifact:8080/your-software-repo/…@sha256:fab1…)
[INFO]  Pushing the syft SBOM of … as an OCI referrer: OpenArtifact's SBOM function can't be used (…)
[INFO]  Attached SBOM to … as OCI referrer sha256:3c1d… of openartifact:8080/…@sha256:fab1… (312 packages) in 8.4s
[INFO]  Scan started for your-software-repo/your-software-repo/bitbetter/api@2026.11.0 -> HTTP 200 (…)
```

Use `OA_SBOM_GENERATORS=syft` to skip OpenArtifact's generator, or
`OA_SBOM_GENERATORS=openartifact` to never pull images.

Notes:

- **Finding the image.** The package listing does not say exactly how an image
  is addressed in the registry. oa-scanner tries `<repo>/<name>@<digest>`, then
  the name without a leading `<repo>/`, then the same paths by tag. A digest
  found by tag replaces the listing's digest for the SBOM and the scan. If none of
  these exist, a warning lists every reference it tried.
- **Relative token realm.** OpenArtifact can answer the registry login challenge
  with a relative realm (`realm="/v2/token"`), which Docker clients reject
  (`realm scheme "" not allowed`). oa-scanner resolves it against the registry
  address. Setting OpenArtifact's `BASE_URL` to its full URL also makes the realm
  absolute for other clients.
- **Token realm on the public URL.** With `BASE_URL` set, OpenArtifact points the
  token realm at its public address (e.g. `https://artifact.example.com/v2/token`),
  so token requests would leave the internal network and go through the reverse
  proxy. oa-scanner sends token requests for `OA_REGISTRY` to that same host
  instead (`http://openartifact:8080/v2/token`). A proxy that is down
  (Traefik: `503 no available server`) then no longer blocks pulls. Realms of
  other registries are left alone.
- **Proxy repositories.** Nothing can be pushed to a proxy, so the SBOMs of its
  images are stored in another way, see
  [Images in proxy repositories](#images-in-proxy-repositories).
- **Once per image per run.** Each manifest digest is processed once while the
  process runs, so a failing image is not pulled again on every tag or sweep.
  Restart oa-scanner to retry.
- **Resources.** The whole image is pulled into the temp directory (`TMPDIR`,
  default `/tmp`) and removed afterwards. Make sure it can hold your largest image.
- **Permissions.** Pulling needs `read` and pushing the SBOM referrer needs `write` on
  the repository. The admin token from [above](#required-openartifact-permissions)
  covers both. The registry uses the token as the password (the username is ignored).
- OpenArtifact also starts an `osv` scan by itself when an SBOM arrives, so the
  first scan of an image can show up twice.

### Images in proxy repositories

With `OA_GENERATE_SBOM=true`, oa-scanner also scans the images that were pulled
through a proxy repository, such as a Docker Hub, Quay or `dhi.io` proxy. It creates
their SBOM with syft. OpenArtifact doesn't accept pushes to a proxy, so the SBOM goes
to the first of these that is available:

| Where the SBOM goes | When | Where the results are |
|---|---|---|
| OpenArtifact's SBOM upload (`POST …/sbom/upload`) | the OpenArtifact version has it. oa-scanner checks this once per sweep | on the proxied image |
| the hosted docker repository named in `OA_PROXY_SBOM_REPO` (`sbom.proxy_repo`) | the OpenArtifact version has no upload, and the setting is used | in that repository, under the digest of the image |
| nowhere | otherwise | the images are not scanned; one warning per repository says why |

```
[INFO]  Completed repository discovery sweep (3 repositories queued: 1 hosted, 2 proxy)
[INFO]  hub/library/alpine@3.18.0 is a multi-platform image: scanning 1 platforms (linux/amd64)
[INFO]  Stored the SBOM of hub/library/alpine@sha256:c066… (15 packages), uploaded to hub, in 1.523s
[INFO]  Scan started for hub/library/alpine@3.18.0 -> HTTP 200 (…)
```

- **Only what was pulled.** Images nobody pulled are not in OpenArtifact's listing.
  Of a multi-platform image, only the platforms in the proxy's cache are scanned, so a
  sweep does not download the others. When no platform was pulled, such as for an image
  only a Helm chart names, one platform is scanned: the first of `OA_PLATFORMS`, else
  `linux/amd64`. This downloads it through the proxy.
- **Upstream requests.** Reading an image through the proxy can make OpenArtifact ask
  the upstream for a manifest. That counts towards its rate limit (e.g. Docker Hub).
- **`OA_PROXY_SBOM_REPO`.** Create a separate hosted docker repository for it. It holds
  only SBOMs, no images, at `<proxy repository>/<image>`. A policy that quarantines
  an image there does **not** block the download from the proxy. It needs
  `OA_SBOM_PUSH=true` (default) and is not used once OpenArtifact has the upload.
- `syft` must be in `OA_SBOM_GENERATORS`: OpenArtifact's own generator can only attach
  an SBOM to an image in a hosted repository.

### Origin sync: SBOM, signatures, attestations and VEX from the source

With `OA_ORIGIN_SYNC=true`, oa-scanner checks where an image comes from. If that
origin publishes supply-chain metadata, oa-scanner brings the missing pieces into
OpenArtifact before it scans the image. This runs once per image while the process runs.

**Where the origin is:**

| Repository | Origin |
|---|---|
| proxy (e.g. `dhi-io` → `https://dhi.io`) | the repository's `upstream_url` + image name, e.g. `dhi.io/nginx` |
| hosted, listed in `OA_ORIGINS` | the mapped registry prefix + the image name inside the repository. With `OA_ORIGINS="your-software-repo=ghcr.io"`, the image `your-software-repo/bitbetter/api` in repository `your-software-repo` maps to `ghcr.io/your-software-repo/bitbetter/api` |
| hosted, not listed | none (skipped) |

**What is looked for** at the origin, for the same manifest digest:

- cosign tags `sha256-<hex>.sig` (signature), `.att` (attestations), `.sbom`
- OCI referrers (Sigstore bundles, SPDX/CycloneDX SBOMs, in-toto attestations)
- BuildKit attestation manifests inside an image index (`docker buildx --sbom --provenance`)

Attestations are classified by predicate type: `provenance` (SLSA), `vex` (OpenVEX),
`sbom` (SPDX / CycloneDX), `vuln-scan` and other `attestation`s.

**What happens:**

| | Proxy repository | Hosted repository (mapped) |
|---|---|---|
| Report what the origin has | ✓ | ✓ |
| Copy missing `.sig` / `.att` tags and referrers next to the image. An origin SBOM goes in through OpenArtifact's SBOM function when it fits, otherwise it is copied too | – (proxies are read-only in OpenArtifact) | ✓ OpenArtifact indexes them: *Attestations* tab, provenance gates, SBOM for scans |
| Re-publish a BuildKit SBOM as an OCI referrer when no other SBOM exists | – | ✓ |
| Import OpenVEX statements as OpenArtifact VEX decisions for the digest | ✓ | ✓ |

```
[INFO]  Origin dhi.io/nginx@sha256:36ac… has 1 provenance, 1 sbom, 2 signature, 1 vex
[INFO]  Origin attachments of dhi-io/nginx@1.27 are not copied: proxy repository "dhi-io" is read-only in OpenArtifact
[INFO]  VEX import for dhi-io/nginx@1.27 from dhi.io/nginx@sha256:36ac…: 41 applied, 0 unchanged
[INFO]  Copied 3 attachments from ghcr.io/your-software-repo/bitbetter/api to openartifact:8080/your-software-repo/your-software-repo/bitbetter/api (0 already present)
```

Details:

- **The digest must match.** Only attachments of the exact same manifest digest
  are used. If the origin does not have that digest (a rebuilt or re-tagged image),
  this is logged and nothing is synced.
- **SBOM order.** An SBOM from the origin is used first. syft generation
  (`OA_GENERATE_SBOM`) only runs when the origin has none.
- **VEX decisions** are recorded with `PUT /vex/statements`. OpenVEX
  `not_affected` statements without a justification are skipped, because
  OpenArtifact requires one. Statements OpenArtifact already holds with the same
  status and justification are not rewritten. The impact statement notes
  `imported by oa-scanner from <origin>`.
- **Proxy images** get their VEX decisions, but not the origin's SBOM. They are scanned
  from an SBOM made with syft, see [Images in proxy repositories](#images-in-proxy-repositories).
- **Rate limits (Docker Hub).** Existence checks use `HEAD` requests, which
  Docker Hub does not count as pulls. Manifests are only fetched when an
  attachment exists. The image index and BuildKit attestations are read from
  OpenArtifact's own copy. When a registry still answers `429` /
  `TOOMANYREQUESTS`, origin checks for that registry pause for
  `OA_ORIGIN_BACKOFF` (default 30 minutes), with one warning. Scans continue,
  and the paused images are checked again in a later sweep. Anonymous Docker Hub
  limits are low: configure credentials (below).
- **Unsigned attestations** (BuildKit provenance, plain SBOMs) are normal. They are
  counted in the `(x of y verified)` summary and listed at debug level only.
  Failed signatures and attestations about another image are warnings.
- **Origin credentials.** Origins are read with the Docker credential file:
  mount a `config.json` (from `docker login dhi.io`, `docker login ghcr.io`, …) and
  set `DOCKER_CONFIG` to its directory. OpenArtifact itself is accessed with `OA_TOKEN`.

  ```sh
  docker run -v ~/.docker/config.json:/docker/config.json:ro -e DOCKER_CONFIG=/docker \
    -e OA_ORIGIN_SYNC=true -e OA_ORIGINS="your-software-repo=ghcr.io" ... oa-scanner
  ```

#### Signature verification

Before anything from an origin is imported, oa-scanner verifies its signature
against public keys you trust. This is on by default (`OA_VERIFY_SIGNATURES=true`).
Only verified items are copied into OpenArtifact or imported as VEX decisions.

| Item | Verified when |
|---|---|
| cosign image signature (`.sig`) | the signature in the layer annotation checks against a trusted key **and** the signed payload names the image digest |
| cosign attestation (`.att`, DSSE envelope) | the DSSE signature over the payload checks against a trusted key **and** the in-toto statement lists the image digest as subject |
| Sigstore bundle referrer (DSSE inside) | same as `.att` |
| unsigned items (`.sbom` tags, plain SBOM referrers, BuildKit attestations) | never. Imported only with `OA_IMPORT_UNSIGNED=true` |
| keyless (Fulcio certificate) signatures | never. There is no transparency-log or identity check, so trust a key instead |

A manifest that holds several attestations (an `.att` tag) is copied only when
**all** of them verify. Statements that fail are reported per reason:

```
[INFO]  Origin dhi.io/nginx@sha256:36ac… has 1 provenance, 1 sbom, 2 signature, 1 vex (5 of 5 verified)
[WARN]  Not importing provenance, sbom, signature, vex for your-software-repo/… from origin: signature does not verify with the trusted keys
[WARN]  Not importing sbom for … from origin: not signed
[WARN]  Not importing vex for … from origin: attestation is about another image digest
```

Trusted keys are set per origin with `OA_TRUST_KEYS`. A key applies to every
origin repository that starts with its prefix, ending at a `/` (`*` matches all).
A key is a PEM public key (ECDSA P-256/384/521, RSA, Ed25519, or a certificate),
read from a file or an `http(s)` URL. URLs are fetched once and cached.

```sh
OA_TRUST_KEYS="dhi.io=/keys/dhi.pub,ghcr.io/your-software-repo=/keys/your-software-repo-cosign.pub"
```

Use the public key the image publisher signs with (`cosign.pub`). Docker
publishes the signing key for Docker Hardened Images; see its DHI documentation.
If origin sync is on and `OA_TRUST_KEYS` is empty, a warning is logged at
startup and nothing is imported. OpenArtifact verifies copied attachments again
against the repository's own attestation trust configuration
(*Settings → Security → Attestations*).

### License scans

With `OA_SCAN_LICENSES=true` (`scan.licenses` in the config file), oa-scanner also
asks OpenArtifact for the licenses of every package, in sweeps and on webhooks.
OpenArtifact reads the license the package file declares, checks it against the
license policies of the repository and the global ones, and keeps the result:

```
[INFO]  License of npm/lodash@4.17.20: MIT
[WARN]  License policy "no-gpl" (block) violated by npm/some-lib@1.0.0: …
```

> **A policy with action `block` quarantines a package that violates it:**
> OpenArtifact refuses its download until an administrator approves it. Without
> such a policy the scan only records and reports.

| Format | License read from |
|---|---|
| `npm`, `pypi`, `composer`, `nuget`, `rubygems`, `helm` | the package file |
| `maven` | the `.pom`, also the parent's when that is stored or cached. A quarantine therefore applies to the `.pom`, not to the jar |
| `cargo` | the `.crate` file; hosted repositories only, OpenArtifact can't read a proxied crate |
| `docker` | not scanned here: the licenses are in the image's SBOM |
| anything else (`apk`, `cran`, `deb`, `go`, `pub`, `rpm`, …) | – OpenArtifact reads no license from these |

### Helm charts

There are no advisories for charts, so a chart is not scanned by its name and
version like other packages. Two options scan what it deploys. Both are off by
default, and work in sweeps and on webhooks:

| Setting | What it does | Where the results are |
|---|---|---|
| `OA_SCAN_CHART_IMAGES` (`scan.chart_images`) | renders the chart like `helm template` and scans the images it uses | on the images |
| `OA_SCAN_CHART_CONFIG` (`scan.chart_config`) | asks OpenArtifact to check the chart's settings, such as privileged containers, with `trivy config` | on the chart |

**Images.** Each image is looked for in the docker repositories of OpenArtifact:
first the hosted ones, by its path with or without the original registry
(`jetstack/app` or `quay.io/jetstack/app`), then the proxies of its registry.
Asking a proxy for an image makes it fetch the manifest. From there an image is
scanned like any other [image in a proxy repository](#images-in-proxy-repositories).

```
[INFO]  Chart charts/cert-manager@v1.14.2 deploys 4 images, 3 of them in OpenArtifact
[WARN]  Images of chart charts/cert-manager@v1.14.2 not scanned, as no docker repository of OpenArtifact has them: quay.io/…
```

- Only the chart's default values are used. Images that other values switch on
  are not found, and neither are images named in an argument of a container.
- A chart that cannot be rendered without values of your own is reported and
  its images are not scanned.
- `OA_EXCLUDE_REPOS` applies to the docker repositories too.

**Configuration.** This needs an OpenArtifact version that can scan the `helm`
ecosystem, with `trivy` installed. An older version refuses the request;
oa-scanner then logs one warning per sweep and goes on with everything else:

```
[WARN]  This OpenArtifact version cannot check the configuration of Helm charts: OA_SCAN_CHART_CONFIG has no effect until it is upgraded
```

`OA_SCANNERS` does not matter for this check: only `trivy` can do it.

### Multiple scanners

Set `OA_SCANNERS` to run several scanners in one scan, for example
`OA_SCANNERS=osv,trivy,grype`. OpenArtifact merges their findings into one result.

A scanner that cannot run makes the whole scan end `partial`, so oa-scanner only
requests scanners that can do the job:

1. **Ecosystem support.** Each request includes only the configured scanners that
   cover the package's ecosystem:

   | Ecosystem | `osv` | `trivy` | `grype` |
   |---|:-:|:-:|:-:|
   | `cargo`, `composer`, `go`, `maven`, `npm`, `nuget`, `pub`, `pypi`, `rubygems` | ✓ | ✓ | ✓ |
   | `apk` | ✓ | ✓ | ✓ |
   | `cran` | ✓ | – | – |
   | `deb`, `rpm` (`trivy`/`grype` need the distribution release, otherwise OpenArtifact substitutes `osv`) | ✓ | ✓ | ✓ |
   | `docker` (packages of the image SBOM) | ✓ | ✓ | ✓ |

2. **Readiness.** If `trivy` or `grype` is configured, oa-scanner asks
   `GET /api/v1/repositories/{name}/vuln/scanners` which scanners are ready.
   It checks at the start of every sweep, and at most every 5 minutes otherwise.
   A scanner that is not installed or has no vulnerability database yet is left
   out, with one warning:

   ```
   [WARN]  Scanner trivy is not ready on OpenArtifact (scanner_db_unavailable: …); it is left out of scan requests until it is
   [INFO]  Scanner trivy is ready again; it is included in scan requests
   ```

   If the check itself fails, the configured scanners are requested as-is.

3. **Fallback.** When none of the configured scanners qualifies, for example
   `OA_SCANNERS=trivy` while `trivy` is not ready, the scan falls back to `osv`, which is
   always ready. A package is never left unscanned because of the scanner choice.

The scanners used are logged per scan:
`[INFO]  Scan started for npm/lodash@4 -> HTTP 200 (scan id …, status scanning, scanners osv,trivy,grype)`.

`trivy` and `grype` are not part of the OpenArtifact release image. Install them
on the OpenArtifact server: see OpenArtifact's
[scanner setup](https://github.com/openartifact/openartifact/blob/main/docs/security/scanner-setup.md).

### Busy server (HTTP 429)

OpenArtifact runs a limited number of scans at a time and answers
`429 too_many_scans` when all its slots are in use. This happens quickly with
`trivy`/`grype`. A scan request then waits for a free slot instead of being
dropped. It retries every 15 seconds, or as long as `Retry-After` says, for up
to `OA_SCAN_SLOT_WAIT` (default 15 minutes):

```
[INFO]  OpenArtifact has no free scan slot for your-software-repo/bitbetter/identity@2026.11.3 (HTTP 429); waiting for one, up to 15m0s
[INFO]  Scan started for your-software-repo/bitbetter/identity@2026.11.3 -> HTTP 200 (…)
```

If no slot frees up in time, the scan is logged as an error and retried in the
next sweep. Other 429 answers are retried quietly (debug level) with back-off.

### Scan results

Scans run in the background inside OpenArtifact. oa-scanner logs the returned
scan id (`Scan started for … (scan id …, status scanning)`). Results are visible
in OpenArtifact's **Security** view.

---

## Required OpenArtifact permissions

oa-scanner calls these OpenArtifact endpoints. Their requirements, per the
OpenArtifact [RBAC](https://github.com/openartifact/openartifact/blob/main/docs/security/rbac.md)
and [scanning API](https://github.com/openartifact/openartifact/blob/main/docs/reference/api/scanning.md) docs:

| What oa-scanner does | Endpoint | Permission needed |
|---|---|---|
| Discover repositories | `GET /api/v1/repositories` | Any authenticated principal. Only repositories the token can **read** are returned. |
| List packages of a repository | `GET /api/v1/repositories/{name}/packages` | **`read`** on the repository |
| Read the header of a proxied `deb` or `rpm` | `GET /api/v1/repositories/{name}/packages/{id}/download` | **`read`** on the repository |
| Start a vulnerability scan | `POST /api/v1/repositories/{name}/vuln/scan` | **Global `manage`** (admin): *"403 Admin access required"* |
| Upload the SBOM of an image in a proxy repository (`OA_GENERATE_SBOM`) | `POST /api/v1/repositories/{name}/sbom/upload` | **Global `manage`** (admin) |
| Start a license scan (`OA_SCAN_LICENSES`) | `POST /api/v1/repositories/{name}/license/scan` | **Global `manage`** (admin) |

So the token needs **`read` + `manage` on all repositories** (`.*`).

> **Why global?** In OpenArtifact every `/api/v1/*` management route, including
> all scan endpoints, requires `manage` on repository `""` / path `""`, i.e. a
> global administrator. Project roles (`viewer`, `developer`, `maintainer`,
> `owner`) never grant `manage`, and a repository-limited `manage` target is not
> enough. This also applies when you run oa-scanner in single-repository mode
> (`OA_SCAN_ALL=false`).

If the permission is missing, OpenArtifact answers:

```
403 {"action":"manage","error":"forbidden","path":""}
```

oa-scanner then logs one `[ERROR] Scan denied … needs the "manage" permission …`
line and skips that repository's remaining packages for 5 minutes or until the next sweep.

### Token type

| Token | Works? | Why |
|---|---|---|
| Access token (`oa_pat_…`, kind `access`) | **Yes** | Can do everything its owner can, including the management API |
| Deploy token (`oa_dep_…`, kind `deploy`) | **No** | `manage` is always denied, so `/api/v1/*` management routes are unreachable |
| Legacy API key | Yes, not recommended | Full admin, deprecated and disabled by default |

### Recommended setup: a dedicated service account

1. **Create a service account**, e.g. `oa-scanner`
   (*Admin → Service accounts*, or `POST /api/v1/service-accounts`).
   Service accounts have no password and cannot log in to the web UI.

2. **Create a permission target** with `read` and `manage` on everything:

   ```json
   {
     "name": "oa-scanner",
     "repository_filter": ".*",
     "path_pattern": ".*",
     "actions": ["read", "manage"]
   }
   ```

3. **Assign the target** to the service account (principal type `user`).

4. **Issue an access token** (kind `access`, *not* `deploy`) for the service account
   (*Settings → Access tokens*, or `POST /api/v1/users/{id}/tokens` from an admin's
   interactive session; tokens cannot mint tokens). Optionally:
   - set `scopes` to the `oa-scanner` target. Scopes can only narrow the owner's rights.
   - set `expires_at`. The maximum is 2 years.

5. **Verify** it is treated as admin:

   ```sh
   curl -s -H "Authorization: Bearer $OA_TOKEN" "$OA_URL/api/v1/auth/me"   # expect "is_admin": true
   ```

6. Pass the token to oa-scanner as `OA_TOKEN`, or preferably as a file via `OA_TOKEN_FILE`.

> ⚠️ `manage` is coarse: it covers the whole `/api/v1/*` admin surface (users,
> settings, repositories…). Treat `OA_TOKEN` as an admin credential: store it in a
> secret manager, mount it with `OA_TOKEN_FILE`, rotate it with `expires_at`, and
> never put it in images or source control.

### Webhook (optional)

To scan new uploads immediately, configure an OpenArtifact webhook that points to
`http://<oa-scanner>:9090/webhook` with a secret, and set the same secret as
`OA_WEBHOOK_SECRET`. oa-scanner verifies the `X-Hub-Signature-256` /
`X-OpenArtifact-Signature` HMAC-SHA256 header.

---

## Docker Compose

`compose.yaml` runs oa-scanner, and optionally OpenArtifact and Traefik through
profiles:

| Profile | Starts |
|---|---|
| (none) | `oa-scanner` only, for an OpenArtifact that runs elsewhere (set `url` and `registry.host` in `config/oa-scanner.yaml`) |
| `openartifact` | + `openartifact` and `postgres` (and a one-shot `openartifact-check` that stops the start when a required secret is missing) |
| `traefik` | + `traefik` on ports 80/443 with Let's Encrypt, routing `OPENARTIFACT_DOMAIN` to OpenArtifact |

```sh
cp .env.example .env                    # secrets, profiles, domains
cp openartifact.env.example openartifact.env   # optional: any OpenArtifact setting
docker compose --profile openartifact --profile traefik up -d --build
# or set COMPOSE_PROFILES=openartifact,traefik in .env and run: docker compose up -d
```

| File | Holds |
|---|---|
| `.env` | Compose variables: `COMPOSE_PROFILES`, the oa-scanner secrets (`OA_TOKEN`, `OA_WEBHOOK_SECRET`, `OA_TRIGGER_TOKEN`), the OpenArtifact secrets (`POSTGRES_PASSWORD`, `AUTH_HMAC_KEY`, `OPENARTIFACT_SECRET_KEY`), domains, ports, images |
| `config/oa-scanner.yaml` | Every oa-scanner setting. Edits restart the scanner (see [config file](#config-file-yaml)) |
| `openartifact.env` | Optional. Every OpenArtifact setting, listed with its default in `openartifact.env.example` |
| `keys/` | Public keys for signature verification, mounted at `/keys` |

**Networks.** Each network connects only the services that need each other:

| Network (default name) | Services | Hostnames |
|---|---|---|
| `backend` (`oa-backend`) | `openartifact`, `oa-scanner` | `oa-scanner.internal` (`OA_SCANNER_HOSTNAME`), `openartifact.internal` (`OPENARTIFACT_HOSTNAME`) |
| `frontend` (`oa-frontend`) | `traefik`, `openartifact` | – |
| `database` (`oa-database`, internal) | `openartifact`, `postgres` | – |

oa-scanner is only on `backend`: Traefik and PostgreSQL can't reach it. The
backend has outside access, because the scanner fetches signatures and SBOMs
from registries such as ghcr.io.

**OpenArtifact in another compose project** (without the `openartifact`
profile): the `oa-scanner.internal` name only resolves for containers on the
same network as the scanner. OpenArtifact checks the webhook URL by resolving
it, so otherwise saving the webhook fails with
`invalid url: cannot resolve host "oa-scanner.internal"`. Either:

- join the scanner to OpenArtifact's network: set `OA_BACKEND_EXTERNAL=true` and
  `OA_BACKEND_NETWORK=<that network>` (see `docker network ls`), and set `url` and
  `registry.host` in `config/oa-scanner.yaml` to OpenArtifact's name on it; or
- add the `oa-backend` network to OpenArtifact's compose file as an external
  network (`networks: {oa-backend: {external: true}}`), so it joins the
  scanner's network.

Check which containers are on the network, and the scanner's aliases:
`docker network inspect oa-backend --format '{{range .Containers}}{{.Name}} {{end}}'`.

Notes:

- **OpenArtifact image.** OpenArtifact publishes no image, so compose builds it
  from `https://github.com/openartifact/openartifact.git` (`OPENARTIFACT_REF`,
  default `main`) with all scanners bundled (`OPENARTIFACT_SCANNERS=all`).
  `OPENARTIFACT_RUNTIME=dhi` needs `docker login dhi.io`; use `distroless`
  otherwise. Set `OPENARTIFACT_IMAGE` to use a prebuilt image.
- **First login.** Without `OPENARTIFACT_BOOTSTRAP_ADMIN_PASSWORD` OpenArtifact
  prints a generated admin password once: `docker compose logs openartifact`.
  Then create the scanner's token ([permissions](#required-openartifact-permissions))
  and put it in `OA_TOKEN`.
- **Webhook.** Point it at `http://oa-scanner.internal:9090/webhook`.
  `OPENARTIFACT_ALLOW_PRIVATE_UPSTREAMS` defaults to `true` in this file, so
  OpenArtifact may call that private address.
- **Behind Traefik.** Set `BASE_URL=https://<OPENARTIFACT_DOMAIN>`,
  `TRAEFIK_ACME_EMAIL`, and `OPENARTIFACT_TRUSTED_PROXIES` (the compose
  network). Traefik's 60-second request timeout is turned off, so large image
  pushes don't break. The scanner keeps talking to `openartifact.internal:8080` directly
  over the backend network.
- **Ports.** OpenArtifact (8080) and oa-scanner (9090) are published on
  `127.0.0.1` only; change `OPENARTIFACT_BIND` / `OA_SCANNER_BIND` to expose them.
- **Data.** Volumes `postgres_data`, `artifacts_data`, `backups_data`,
  `scanner_cache`, `traefik_letsencrypt` and `scanner_tmp` (syft's work
  directory, so large images don't fill RAM).

## Configuration

Settings come from environment variables, from a YAML file, or both. Secrets
also accept a `<NAME>_FILE` variant that reads the value from a file (takes
precedence).

### Config file (YAML)

Point `OA_CONFIG` (or the `-config <path>` flag) at a YAML file. **The file
leads:** a setting in the file wins over the same environment variable, and
environment variables only fill in what the file leaves out (typically the
secrets). At startup the scanner logs whether the file was loaded, and which
environment variables the file overrides:

```
[INFO]  Config file /config/oa-scanner.yaml loaded (12 settings); it takes precedence over environment variables
[WARN]  Environment variables overridden by the config file: OA_SCAN_CRON
```

**Missing or invalid file.** The scanner still starts, on environment variables
and defaults, and reports it as an ERROR:

```
[ERROR] Config file /config/oa-scanner.yaml NOT loaded: does not exist. Running on environment variables and defaults; it is loaded automatically once it exists and is valid
```

As soon as the file exists (even if its directory is created later) and is
valid, the scanner restarts itself and loads it.

```yaml
url: http://openartifact:8080
token_file: /run/secrets/oa_token        # or: token: ...
webhook_secret_file: /run/secrets/oa_webhook_secret
trigger_token_file: /run/secrets/oa_trigger_token
listen_addr: ":9090"
debug: false

scan:
  all: true
  repo: ""                 # single-repository mode when all: false
  exclude_repos: [brew, nix]
  cron: "0 */6 * * *"
  cron_enabled: true       # false: no periodic scans
  on_startup: true
  scanners: [osv, trivy, grype]
  licenses: false          # true: also scan package licenses
  chart_images: false      # true: scan the images Helm charts deploy
  chart_config: false      # true: check Helm chart settings (needs OpenArtifact support)
  platforms: all           # or [linux/amd64, linux/arm64]
  slot_wait: 15m

retry:
  max: 5
  delay: 3s

sbom:
  generate: true
  generators: [openartifact, syft]
  push: true
  buildkit: true
  # proxy_repo: oa-proxy-sboms   # only for an OpenArtifact version without SBOM upload

registry:
  host: openartifact:8080
  insecure: true

origin:
  sync: false
  backoff: 30m
  origins:
    your-software-repo: ghcr.io

verify:
  signatures: true
  import_unsigned: false
  trust_keys:
    dhi.io: /keys/dhi.pub
```

Every key maps to the environment variable in the table below (`scan.cron` is
`OA_SCAN_CRON`, `verify.trust_keys` is `OA_TRUST_KEYS`, …). Lists become
comma-separated values and maps become `key=value` pairs. The variable names
themselves are also accepted as top-level keys (`OA_URL: …`). An unknown key is
an error, so typos are caught.

**Reload on change.** The scanner watches the file (directory events, plus a
check every 10 seconds for mounts that deliver no events). When its content
changes and the new configuration is valid, it shuts down gracefully and restarts itself in
the same process (same PID, so the container keeps running). Running scans are
cancelled and the startup scan runs again if `scan.on_startup` is on. An invalid
file (YAML error, unknown key, bad cron expression, …) or a deleted file is
logged once as an ERROR and ignored; the running configuration stays. Editors that replace the file and
Kubernetes ConfigMap updates are detected. Changes to secret files
(`token_file`, …) are not watched; they apply on the next restart.

In a container, mount the directory rather than a single file, so updates are
visible inside the container:

```yaml
services:
  oa-scanner:
    environment:
      OA_CONFIG: /config/oa-scanner.yaml
    volumes:
      - ./config:/config:ro
```

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `OA_URL` | `http://localhost:8080` | Base URL of OpenArtifact |
| `OA_TOKEN` / `OA_TOKEN_FILE` | – | OpenArtifact access token (see [permissions](#required-openartifact-permissions)) |
| `OA_SCAN_ALL` | `true` | `true`: scan every readable repository. `false`: scan only `OA_REPO` |
| `OA_REPO` | `default` when `OA_SCAN_ALL=false` | Repository for single-repository mode |
| `OA_EXCLUDE_REPOS` | – | Comma-separated repositories to skip (all-repos mode) |
| `OA_CONFIG` | – | YAML config file (same as `-config <path>`); its settings win over environment variables. A missing file is reported, not fatal. See [config file](#config-file-yaml) |
| `OA_SCAN_CRON` | `0 */6 * * *` | Cron schedule for full sweeps. `off` / `disabled` also disables it |
| `OA_SCAN_CRON_ENABLED` | `true` | `false` switches the periodic cron scan off. Startup scans, webhooks and `POST /scan` still work |
| `OA_SCAN_ON_STARTUP` | `true` | Run a full sweep at startup. It skips artifacts scanned after the last scheduled cron run (read from `GET …/vuln/scans` and `GET …/license/scans`) |
| `OA_WEBHOOK_SECRET` / `_FILE` | – | HMAC secret for `/webhook`. Unset means signatures are not checked |
| `OA_TRIGGER_TOKEN` / `_FILE` | – | Bearer token required by `POST /scan`. Unset means the endpoint is open (a warning is logged) |
| `OA_SCANNERS` | – | Comma-separated scanners: `osv`, `trivy`, `grype`. Empty means the server default (`osv`). See [multiple scanners](#multiple-scanners). An unknown name stops the program at startup |
| `OA_SCAN_LICENSES` | `false` | Also scan the licenses packages declare and apply the license policies. See [license scans](#license-scans) |
| `OA_SCAN_CHART_IMAGES` | `false` | Scan the images that Helm charts deploy. See [Helm charts](#helm-charts) |
| `OA_SCAN_CHART_CONFIG` | `false` | Check the settings of Helm charts with Trivy. Needs an OpenArtifact version that supports it. See [Helm charts](#helm-charts) |
| `OA_GENERATE_SBOM` | `false` | Generate and attach an SBOM for docker images that have none. See [images without an SBOM](#images-without-an-sbom) |
| `OA_SBOM_GENERATORS` | `openartifact,syft` | SBOM generators to try, in order: `openartifact` (OpenArtifact's `sbom/generate` + `attach`), `syft` (pull the image and catalog it) |
| `OA_SBOM_PUSH` | `true` | Push an SBOM as an OCI referrer of the image (no tag) when OpenArtifact's own SBOM function can't take it (over 4096 bytes, platform image, attach failed). `false`: never push SBOMs |
| `OA_SBOM_BUILDKIT` | `true` | Publish the SBOM and provenance that `docker buildx --sbom --provenance` stores in the image index as OCI referrers, so OpenArtifact shows and scans them. See [BuildKit SBOM and provenance](#buildkit-sbom-and-provenance) |
| `OA_PROXY_SBOM_REPO` | – | Hosted docker repository for the SBOMs and scan results of images in proxy repositories. Only used when the OpenArtifact version has no SBOM upload. See [images in proxy repositories](#images-in-proxy-repositories) |
| `OA_REGISTRY` | host of `OA_URL` | Registry `host[:port]` for pulling images and pushing SBOMs |
| `OA_REGISTRY_INSECURE` | `true` if `OA_URL` is `http://` | Talk to the registry over plain HTTP |
| `OA_PLATFORMS` | `all` | Platforms of multi-platform images to scan, e.g. `linux/amd64,linux/arm64`. See [multi-platform images](#multi-platform-images) |
| `OA_ORIGIN_SYNC` | `false` | Sync SBOM, signatures, attestations and OpenVEX from the image's origin. See [origin sync](#origin-sync-sbom-signatures-attestations-and-vex-from-the-source) |
| `OA_ORIGINS` | – | Origins for hosted repositories: `repo=registry/prefix,…`, e.g. `your-software-repo=ghcr.io` |
| `OA_ORIGIN_BACKOFF` | `30m` | Pause of origin checks at a registry that answered with a rate limit (`429`/`TOOMANYREQUESTS`) |
| `OA_VERIFY_SIGNATURES` | `true` | Import only origin attachments whose signature verifies against `OA_TRUST_KEYS`. See [signature verification](#signature-verification) |
| `OA_TRUST_KEYS` | – | Trusted public keys per origin: `origin-prefix=key-file-or-url,…` (`*` = all origins) |
| `OA_IMPORT_UNSIGNED` | `false` | Also import unsigned SBOMs and attestations from origins |
| `DOCKER_CONFIG` | `~/.docker` | Directory of the `config.json` with credentials for origin registries |
| `OA_RETRY_MAX` | `5` | Retries for connection errors and HTTP 5xx/429. Scan requests handle 429 with `OA_SCAN_SLOT_WAIT` instead |
| `OA_SCAN_SLOT_WAIT` | `15m` | How long a scan waits for a free OpenArtifact scan slot when it gets `429 too_many_scans`. It retries every 15s, or as long as `Retry-After` says |
| `OA_RETRY_DELAY` | `3s` | Initial retry delay, doubled per attempt, capped at 60s |
| `LISTEN_ADDR` | `:9090` | HTTP listen address |
| `OA_DEBUG` | `false` | Enable debug output (same as `OA_LOG_LEVEL=debug` or `-debug`) |
| `OA_LOG_LEVEL` | – | `debug` enables debug output |

Group repositories are always skipped; their members are scanned directly.

## HTTP endpoints

| Method | Path | Description |
|---|---|---|
| `POST` | `/scan` | Start a full sweep. Returns `202`, `401` (bad token), `409` (sweep running) |
| `POST` | `/scan?repo=<name>` | Sweep one repository. Returns `400` in single-repo mode for another repo |
| `POST` | `/webhook` | OpenArtifact webhook receiver |
| `GET` | `/healthz` | Liveness probe, returns `ok` |

```sh
curl -X POST -H "Authorization: Bearer $OA_TRIGGER_TOKEN" http://localhost:9090/scan
curl -X POST -H "Authorization: Bearer $OA_TRIGGER_TOKEN" "http://localhost:9090/scan?repo=npm-local"
```

The binary also has a `-healthcheck` flag for container health checks in shell-less images.

## Logging

Every line carries a level: `[DEBUG]`, `[INFO]`, `[WARN]`, `[ERROR]`, `[FATAL]`.

```
2026/12/13 15:40:35.958234 [INFO]  Listening on :9090 (mode=all-repos, cron="0 */6 * * *", startup_scan=true, retries=5)
2026/12/13 15:40:37.619846 [WARN]  Connection error on GET /api/v1/repositories/npm-local/packages: ...
2026/12/13 15:40:37.631241 [ERROR] [npm-local] Repo packages fetch failed: ...
```

Debug mode (`OA_DEBUG=true`, `OA_LOG_LEVEL=debug` or `-debug`) traces every
step and HTTP call: the effective configuration, each request with attempt
number, status and duration, pagination, skipped repositories and packages with
the reason, and webhook and trigger decisions. Secrets are never logged, only
`<set>` / `<unset>`.

## Architecture

The architecture is modelled in [FINOS CALM](https://calm.finos.org)
([`docs/calm`](docs/calm)). The CALM CLI generates the architecture, flow
(sequence), node and relationship diagrams from it, plus a class diagram and
the application flow: see [`docs/`](docs/README.md). Regenerate them with
`make docs`.

## Development

### Git hooks

`.githooks` holds two hooks. Install them once per clone:

```sh
make hooks       # git config core.hooksPath .githooks
make pre-push    # run the pre-push checks without pushing
```

- **pre-commit**: when a commit changes the CALM model (`docs/calm`) or the
  docs tooling (`docs/tooling`), it runs `make docs` and adds the regenerated
  [architecture docs](docs/README.md) to that commit. Other commits are not
  slowed down. Skip it with `git commit --no-verify` or `SKIP_DOCS_HOOK=1`.
- **pre-push**: runs `make ci` (gofmt, `go mod verify`, `go vet`, staticcheck,
  govulncheck, unit tests), `make cst` when `container-structure-test` is
  installed, and `make docs`. The push fails when the committed docs differ
  from the regenerated ones; the regenerated pages are then left in `docs/` to
  commit. It never commits by itself. Skip it with `git push --no-verify` or
  `SKIP_PRE_PUSH=1 git push`.

IDEs such as GoLand run hooks with a minimal `PATH`, without the folders your
shell adds. [`.githooks/hook-env.sh`](.githooks/hook-env.sh) adds the usual
locations of `go`, `docker` and Homebrew; when a tool is still missing, the hook
names it. Add other folders there.

### CI and releases

GitHub Actions (`.github/workflows/`):

- **`ci.yml`**: on every push to `master` and every pull request:
  - **Validate code:** gofmt, `go mod tidy -diff`, `go mod verify`, `go vet`, staticcheck and govulncheck (`make validate` runs the same).
  - **Unit tests:** run with the race detector and coverage.
  - **Container:** the image is built and checked with `test/container-structure-test.yaml`.
- **`release.yml`**: releases have a `YYYYMM-index` version, e.g. `202612-1`, `202612-2`, `202701-1`.
  - A successful push to `master` (including a merged PR) automatically starts a release.
    The next index of the current month (UTC) is taken from the existing tags.
  - **Start a release manually:** *Actions → Release → Run workflow* (or `gh workflow run release.yml`) on `master`.
    Pushing a tag yourself (`git tag 202612-3 && git push origin 202612-3`) also starts a release.
  - Runs the CI checks first.
  - Pushes `ghcr.io/<owner>/oa-scanner` for `linux/amd64` and `linux/arm64`, tagged with the release version (e.g. `202612-1`), `YYYYMM` (newest of the month), `latest` and the commit SHA.
  - BuildKit generates per-platform SBOM and SLSA provenance attestations during the image build. Trivy produces an OpenVEX report from vulnerability findings; it marks detected package vulnerabilities as `affected` and does not assess code reachability.
  - Keylessly signs the multi-platform image tags and OpenVEX attestation with cosign. The VEX report is attached to the GitHub release; the image signature covers the index containing BuildKit's SBOM and provenance attestations.
  - Creates the matching git tag and GitHub release.
- **`dependabot.yml`**: weekly update pull requests (Mondays), each checked by `ci.yml`:
  - **Go modules:** minor and patch updates come grouped in one pull request; major updates and security fixes come separately.
  - **GitHub Actions:** the actions the workflows use.
  - **Base images:** `dhi.io/golang` and `dhi.io/static` in `Containerfile` and `.devcontainer/Dockerfile`.
  - **Compose images:** PostgreSQL and Traefik in `compose.yaml`. New PostgreSQL major versions are skipped: they need a data upgrade.
    The image tags are literals for this; to run other images, override them in `compose.override.yaml`.

The image package is pushed using the workflow's `GITHUB_TOKEN`; ensure the
repository's Actions settings allow it to write packages.

The base images come from `dhi.io`, so the repository needs the secrets
`DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` (a Docker Hub access token with access
to Docker Hardened Images). Add them as Actions secrets and, for
Dependabot's base-image updates, also as Dependabot secrets.


```
.
├── .devcontainer/          Dev container (DHI golang base image)
├── Containerfile           Production image (DHI build + DHI static runtime)
├── Makefile
├── go.work
├── oa-scanner/             Go module
│   ├── main.go, sbom.go, oasbom.go, origin.go, verify.go, platforms.go, transport.go
│   ├── *_test.go           unit tests (next to the code they test, Go convention)
│   ├── helpers_test.go     shared fixtures that use the scanner's types (mock OpenArtifact API, test worker)
│   └── internal/testutil/  shared fixtures without scanner types (log capture, signing, test registries, images)
└── test/
    └── container-structure-test.yaml
```

```sh
make test     # go vet + unit tests with -race
make cover    # coverage summary
make image    # docker build -f Containerfile -t oa-scanner:test .
make cst      # build image + run container-structure-test
```

The production `Containerfile` uses [Docker Hardened Images](https://docs.docker.com/dhi/)
by default and needs `docker login dhi.io`. To use a mirror or custom repository
prefix, set `DHI_IMAGE_PREFIX` (for example `artifact.red-home.nl/dhi-io`) in
`.env` before running `docker compose build`. Set `OA_SCANNER_IMAGE` in `.env`
to choose the built image's name and tag. `make cst` needs
[container-structure-test](https://github.com/GoogleContainerTools/container-structure-test).

### Dev container

Open the project in VS Code or GoLand and choose *Reopen in Container*. The
container uses the DHI `golang` dev image and includes `gopls`, `dlv` and
`staticcheck`. It forwards port 9090, enables debug output, and points `OA_URL` to
`http://host.docker.internal:8080`, an OpenArtifact running on your host.
