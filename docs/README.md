# oa-scanner architecture

The architecture of oa-scanner is modelled in [FINOS CALM](https://calm.finos.org)
(Common Architecture Language Model, schema 1.0):
[`calm/oa-scanner.architecture.json`](calm/oa-scanner.architecture.json).
It is the source of the system, deployment and sequence diagrams below. The
class diagram and the application flow are kept by hand, because CALM models
architecture, not code.

| Folder | Content |
|---|---|
| [`calm/`](calm) | The CALM architecture: nodes, relationships, flows and controls |
| [`calm/controls/`](calm/controls) | One control-requirement JSON schema per control; each control's `config` is validated against it |
| [`diagrams/`](diagrams) | PlantUML sources. `system-*`, `deployment` and `sequence-*` are generated from the CALM model; `class-diagram` and `application-flow` are hand-written |
| [`images/`](images) | Rendered SVG and PNG images |
| [`tools/`](tools) | `check_calm.py` (model checks) and `calm2plantuml.py` (CALM → PlantUML) |
| `validate.sh`, `render.sh` | Validate the model; validate and render the images |

## Regenerating the images

```sh
make calm-validate   # validate the CALM model only
make docs            # validate, then render the images (both in containers)
make docs-local      # the same with a local npx and PlantUML
```

**Validation** (`validate.sh`) runs `tools/check_calm.py` and then the
[FINOS CALM CLI](https://www.npmjs.com/package/@finos/calm-cli)
(`calm validate --strict`, version `CALM_CLI_VERSION`) in a Node container
(`NODE_IMAGE`). The CLI checks the model against the CALM 1.0 schemas and every
control `config` against its requirement schema. The `requirement-url`s point to
`calm/controls/*.requirement.json` on GitHub; `calm/url-mapping.json` maps them
to the local files, so a change is validated before it is pushed. Warnings fail
the run.

**Rendering** (`render.sh`) regenerates the CALM-derived PlantUML sources and
renders every diagram to `images/` (SVG and PNG) with PlantUML in the
`ghcr.io/plantuml/plantuml` container, without network access.

Both containers run as your own user with `docs/` mounted. Override the images
or the engine with e.g. `make docs CONTAINER_ENGINE=podman NODE_IMAGE=...`. The
images come from ghcr.io and public.ecr.aws (the ECR copy of Docker's official
`node` image), not from Docker Hub.

`make docs-local` uses `npx` and `plantuml` from the PATH (`brew install plantuml`) or
`PLANTUML_JAR=/path/to/plantuml.jar` with Java. Graphviz is not needed: the
diagrams use the Smetana layout.

After a change to the code, update the CALM model (or the hand-written
diagrams) and run `make docs`. Do not edit the generated `.puml` files.

## The CALM model

**Nodes**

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
`flow-image-sbom-generation`, `flow-origin-sync`. Each becomes a sequence diagram.

**Controls**: `webhook-authenticity` (HMAC-SHA256), `trigger-authentication`
(bearer token), `service-account-token`, `supply-chain-verification`
(signature verification of origin attachments) and `container-hardening`.

## System diagrams

### System context

The systems and actors around oa-scanner (components collapsed into their system).

![System context](images/system-context.svg)

### System and components

Every CALM node, nested by `composed-of`, with all `connects` and `interacts` relationships.

![System and components](images/system-components.svg)

### Deployment

The containers of `compose.yaml` and the networks they are `deployed-in`.

![Deployment](images/deployment.svg)

## Class diagram

The types of the Go package (`oa-scanner/*.go`), grouped by source file. The
CALM component each file implements is shown in brackets.

![Class diagram](images/class-diagram.svg)

## Application flow

From startup through the four triggers (startup, cron, `POST /scan`,
`POST /webhook`) to the worker and `scanOne` with its SBOM fallbacks.

![Application flow](images/application-flow.svg)

## Sequence diagrams

One per CALM flow. The numbers are the flow's `sequence-number`s; dashed arrows
are transitions with `direction: destination-to-source` (responses).

### Scan on upload (webhook)

![Scan on upload](images/sequence-webhook-scan.svg)

### Scheduled and startup sweep

![Scheduled and startup sweep](images/sequence-scheduled-sweep.svg)

### Scan on request (POST /scan)

![Scan on request](images/sequence-manual-scan.svg)

### Container image without SBOM

![Container image without SBOM](images/sequence-image-sbom-generation.svg)

### Origin sync of a container image

![Origin sync](images/sequence-origin-sync.svg)
