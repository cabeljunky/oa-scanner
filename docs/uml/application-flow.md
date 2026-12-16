---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
id: application-flow
title: Application flow
---

# Application flow

How oa-scanner starts, how scans are triggered and how the worker processes a
scan job. It follows `main.go` (`main`, `runScheduler`, `runWorker`,
`triggerScan`, `scanOne`), `platforms.go` (`scanImage`) and `origin.go`
(`syncOrigin`). Kept by hand in `docs/tooling/templates/uml/application-flow.md`;
the CALM [flows](../index.md) show the same paths as sequence diagrams.

The flow is split in three parts; the rounded boxes connect them.

## 1. Startup and triggers

<p align="center">
  <img src="_diagrams/application-flow-1.svg" alt="Diagram 1" />
</p>

## 2. Worker

<p align="center">
  <img src="_diagrams/application-flow-2.svg" alt="Diagram 2" />
</p>

## 3. scanOne

<p align="center">
  <img src="_diagrams/application-flow-3.svg" alt="Diagram 3" />
</p>
