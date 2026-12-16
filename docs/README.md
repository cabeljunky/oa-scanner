# oa-scanner architecture

The architecture of oa-scanner is modelled in [FINOS CALM](https://calm.finos.org)
(Common Architecture Language Model, schema 1.0):
[`calm/oa-scanner.architecture.json`](calm/oa-scanner.architecture.json).
The CALM CLI (`calm docify`) generates the pages and diagrams in this folder
from it. Start at **[index.md](index.md)**: the architecture and a page for
every node, relationship and flow.

CALM models architecture, not code, so the [class diagram](uml/class-diagram.md)
and the [application flow](uml/application-flow.md) are kept by hand as
Mermaid templates and rendered by the same CLI.

| Path | Content | |
|---|---|---|
| [`calm/`](calm) | The CALM model: nodes, relationships, flows and controls; [`calm/controls/`](calm/controls) holds a requirement schema per control | source |
| [`index.md`](index.md), [`nodes/`](nodes), [`relationships/`](relationships), [`flows/`](flows) | A page per element with its diagram as SVG in `_diagrams/` | generated |
| [`uml/`](uml) | Class diagram and application flow | generated from `tooling/templates/uml` |
| [`tooling/`](tooling) | The generation tooling (below) | source |

Do not edit the generated pages: change the model or the templates and run
`make docs`. The [pre-commit hook](../README.md#git-hooks) does that when a
commit changes the model or the tooling; the pre-push hook checks it.

## Diagrams

### Architecture

All nodes, nested by `composed-of` and `deployed-in`, with their relationships.
`calm docify` draws a node inside one `deployed-in` container only, so
OpenArtifact appears in the database network alone although it is on all three
networks ([deployment relationships](relationships/frontend-network-deployment.md)).

![CALM architecture](_diagrams/index-1.svg)

### Flows

| Flow | Sequence diagram |
|---|---|
| [Scan on upload (webhook)](flows/flow-webhook-scan.md) | ![](flows/_diagrams/flow-webhook-scan-1.svg) |
| [Scheduled and startup sweep](flows/flow-scheduled-sweep.md) | ![](flows/_diagrams/flow-scheduled-sweep-1.svg) |
| [Scan on request (POST /scan)](flows/flow-manual-scan.md) | ![](flows/_diagrams/flow-manual-scan-1.svg) |
| [Container image without SBOM](flows/flow-image-sbom-generation.md) | ![](flows/_diagrams/flow-image-sbom-generation-1.svg) |
| [Origin sync of a container image](flows/flow-origin-sync.md) | ![](flows/_diagrams/flow-origin-sync-1.svg) |

### Main components

| oa-scanner | Scan worker | Origin sync |
|---|---|---|
| ![](nodes/_diagrams/oa-scanner-1.svg) | ![](nodes/_diagrams/scan-worker-1.svg) | ![](nodes/_diagrams/origin-sync-1.svg) |

### Class diagram

The Go types, grouped by source file ([page](uml/class-diagram.md)).

![Class diagram](uml/_diagrams/class-diagram-1.svg)

### Application flow

Startup and triggers, the worker and `scanOne` ([page](uml/application-flow.md)).

| Startup and triggers | Worker | scanOne |
|---|---|---|
| ![](uml/_diagrams/application-flow-1.svg) | ![](uml/_diagrams/application-flow-2.svg) | ![](uml/_diagrams/application-flow-3.svg) |

## The CALM model

**Nodes** (a page each in [`nodes/`](nodes); relationships in [`relationships/`](relationships))

| Node | Type | What it is |
|---|---|---|
| `package-publisher`, `operator` | actor | Pushes packages; runs oa-scanner and calls `POST /scan` |
| `oa-scanner-system` | system | oa-scanner and its data assets |
| `oa-scanner` | service | The Go service, interfaces `POST /webhook`, `POST /scan`, `GET /healthz` on :9090 |
| `http-server`, `scheduler`, `scan-queue`, `scan-worker`, `sbom-generators`, `origin-sync`, `signature-verifier`, `config-watcher` | component | The parts of the process (`composed-of` oa-scanner), each with its source files in `metadata.source` |
| `config-file`, `trust-keys`, `scanner-tmp` | data-asset | `config/oa-scanner.yaml`, the keys of `OA_TRUST_KEYS`, `/tmp` for syft |
| `openartifact-system` | system | OpenArtifact: `openartifact-api` (REST `/api/v1`), `openartifact-registry` (OCI `/v2`), `postgres` |
| `traefik` | service | TLS reverse proxy (compose profile `traefik`) |
| `origin-registries` | system | ghcr.io, docker.io, dhi.io, ...: origin of images and their supply-chain metadata |
| `frontend-network`, `backend-network`, `database-network` | network | The compose networks (`deployed-in`) |

**Flows**: `flow-webhook-scan`, `flow-scheduled-sweep`, `flow-manual-scan`,
`flow-image-sbom-generation`, `flow-origin-sync`. Each has a page with its sequence diagram in [`flows/`](flows).

**Controls**: `webhook-authenticity` (HMAC-SHA256), `trigger-authentication`
(bearer token), `service-account-token`, `supply-chain-verification`
(signature verification of origin attachments) and `container-hardening`.

## Generating

```sh
make calm-validate   # validate the CALM model
make docs            # validate and regenerate the pages and diagrams (container)
make docs-local      # the same with npx and a local Chromium
```

The tooling is in [`tooling/`](tooling):

| File | What it does |
|---|---|
| `generate.sh` | `validate.sh`, then `calm docify --export-diagrams svg` with the default templates and with `templates/`, then `postprocess.py` |
| `validate.sh` | `check_calm.py`, then `calm validate --strict` |
| `check_calm.py` | References and enums of the model (standard library only) |
| `postprocess.py` | Moves the docify output into `docs/`, removes pages of deleted elements, fixes the model paths in the front matter and makes the SVGs reproducible |
| `calm-cli.sh`, `calm-cli.Containerfile` | Runs the CALM CLI in a local image (`oa-scanner-calm-cli:<version>`): the ECR copy of Docker's `node` image (`NODE_IMAGE`), Alpine's Chromium and `@finos/calm-cli` (`CALM_CLI_VERSION`), built on first use |
| `templates/uml/` | Mermaid templates of the class diagram and the application flow |

**Validation** checks the model against the CALM 1.0 schemas and every control
`config` against its requirement schema. The `requirement-url`s point to
`calm/controls/*.requirement.json` on GitHub; `calm/url-mapping.json` maps them
to the local files, so a change is validated before it is pushed. Warnings fail
the run.

**Diagrams**: docify renders each page's Mermaid diagram to an SVG in Chromium.
Mermaid gives every SVG a random id; `postprocess.py` replaces it with one based
on the file name, so an unchanged model gives identical files.

The container runs as your own user with `docs/` mounted. Override the engine
or the base image with e.g. `make docs CONTAINER_ENGINE=podman NODE_IMAGE=...`.
It does not use Docker Hub. `make docs-local` needs `npx` and a Chromium-based
browser (`CALM_BROWSER=/path` if docify does not find it).
