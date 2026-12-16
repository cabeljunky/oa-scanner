---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
id: class-diagram
title: Class diagram
---

# Class diagram

The types of the Go package `main` (`oa-scanner/*.go`), grouped by source file.
CALM models architecture, not code, so this diagram is kept by hand in
`docs/tooling/templates/uml/class-diagram.md`. The CALM components each file
implements are listed below.

| Source file | CALM component |
|---|---|
| `main.go` | [http-server](../nodes/http-server.md), [scheduler](../nodes/scheduler.md), [scan-queue](../nodes/scan-queue.md), [scan-worker](../nodes/scan-worker.md) |
| `config.go` | [config-watcher](../nodes/config-watcher.md) |
| `sbom.go`, `oasbom.go`, `buildkit.go`, `referrer.go` | [sbom-generators](../nodes/sbom-generators.md) |
| `origin.go` | [origin-sync](../nodes/origin-sync.md) |
| `verify.go` | [signature-verifier](../nodes/signature-verifier.md) |
| `platforms.go`, `fresh.go`, `transport.go` | helpers of the scan worker |

<p align="center">
  <img src="_diagrams/class-diagram-1.svg" alt="Diagram 1" />
</p>
