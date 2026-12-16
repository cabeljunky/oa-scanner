---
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

```mermaid
---
config:
  handDrawnSeed: 1
---
flowchart TB
  subgraph startup["Startup"]
    s1["Load config file (OA_CONFIG) and environment"] --> s2["Build ScannerWorker (queue of 2000 ScanJobs)"]
    s2 --> s3["Watch config file (a change re-executes the process)"]
    s2 --> s4["HTTP server :9090 (/webhook, /scan, /healthz)"]
    s2 --> s5["runScheduler (startup sweep, cron)"]
    s2 --> s6(["runWorker: see 2. Worker"])
  end
  s4 --> t0
  s5 --> t0
  t0{"Trigger?"}
  t0 -->|startup| t1["Sweep; skip artifacts scanned after the last cron run"]
  t0 -->|"cron OA_SCAN_CRON"| t2["Full sweep"]
  t0 -->|"POST /scan"| t3{"Bearer OA_TRIGGER_TOKEN ok?"}
  t3 -->|no| t3n["401 Unauthorized"]
  t3 -->|yes| t4{"Sweep already running?"}
  t4 -->|yes| t4y["409 Conflict"]
  t4 -->|no| t5["202 Accepted; sweep all or ?repo="]
  t0 -->|"POST /webhook"| w1{"HMAC signature ok?"}
  w1 -->|no| w1n["401 Unauthorized"]
  w1 -->|yes| w2["202 Accepted"]
  w2 --> w3["ScanJob(repo, name, version)"]
  t1 --> l1["List repositories (skip group and OA_EXCLUDE_REPOS)"]
  t2 --> l1
  t5 --> l1
  l1 --> l2["Per repository: list packages (paged)"]
  l2 --> l3["One ScanJob per artifact (docker: per manifest digest; skip layer blobs and .sig/.att/.sbom tags)"]
  l3 --> q(["Scan queue: see 2. Worker"])
  w3 --> q
```

## 2. Worker

```mermaid
---
config:
  handDrawnSeed: 1
---
flowchart TB
  q(["Scan queue"]) --> k1["Take the next ScanJob"]
  k1 --> k2{"Repository denied earlier (401/403)?"}
  k2 -->|yes| k1
  k2 -->|no| k3{"Resolved (ecosystem and artifact id)?"}
  k3 -->|no| k4["Resolve via the package listing (?package_name=)"]
  k3 -->|yes| k5
  k4 --> k5{"Scanned after the last cron run (startup sweep)?"}
  k5 -->|yes| k1
  k5 -->|no| k6{"Docker image?"}
  k6 -->|no| so(["scanOne: see 3. scanOne"])
  k6 -->|yes| k7["Locate the image in the OpenArtifact registry"]
  k7 --> k8{"Multi-platform index?"}
  k8 -->|no| so
  k8 -->|yes| k9["Origin sync of the index"]
  k9 --> k10["Publish BuildKit SBOM and provenance as OCI referrers"]
  k10 --> k11["scanOne per platform selected by OA_PLATFORMS"]
  k11 --> so
  k11 --> k12["Scan the index (attach a merged SBOM if it has none)"]
  so --> k1
  k12 --> k1
```

## 3. scanOne

```mermaid
---
config:
  handDrawnSeed: 1
---
flowchart TB
  start(["scanOne(job)"]) --> so{"Docker and OA_ORIGIN_SYNC?"}
  so -->|yes| o1["Discover origin attachments (cosign tags, referrers, BuildKit)"]
  o1 --> o2["Verify signatures (OA_TRUST_KEYS)"]
  o2 --> o3["Copy missing attachments; import OpenVEX"]
  o3 --> r1
  so -->|no| r1["POST vuln/scan"]
  r1 --> r2{"HTTP 429 and slot wait not exceeded?"}
  r2 -->|yes| r3["Wait for a free scan slot"] --> r1
  r2 -->|no| r4{"422 no_sbom on a docker image?"}
  r4 -->|no| done(["Log the result: scan started, skipped or failed"])
  r4 -->|yes| g0{"Origin SBOM imported?"}
  g0 -->|yes| g1["Rescan while the SBOM is ingested"] --> g2
  g0 -->|no| g2{"Still 422 and OA_GENERATE_SBOM?"}
  g2 -->|no| done
  g2 -->|yes| g3{"Next generator of OA_SBOM_GENERATORS"}
  g3 -->|openartifact| g4["sbom/generate, wait for the report, attach when it has components"]
  g3 -->|syft| g5["Pull the image and catalog it with syft; hand over via the dependencies property, else push the SBOM as an OCI referrer"]
  g4 --> g6["Rescan (up to 5 attempts)"]
  g5 --> g6
  g6 --> g7{"Still 422 and generators left?"}
  g7 -->|yes| g3
  g7 -->|no| done
```
