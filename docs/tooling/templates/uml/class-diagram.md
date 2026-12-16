---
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

```mermaid
---
config:
  handDrawnSeed: 1
---
classDiagram
direction LR

namespace main_go {
  class Config {
    +BaseURL string
    +APIToken string
    +ScanAllRepos bool
    +TargetRepo string
    +ExcludeRepos map[string]bool
    +WebhookSecret string
    +TriggerToken string
    +ListenAddr string
    +ScanCron string
    +CronEnabled bool
    +ScanOnStartup bool
    +Scanners []string
    +GenerateSBOM bool
    +SBOMGenerators []string
    +Registry string
    +Platforms []v1.Platform
    +OriginSync bool
    +Origins map[string]string
    +VerifySignatures bool
    +TrustKeys []trustKeySource
  }
  class ScannerWorker {
    -cfg Config
    -client http.Client
    -queue chan ScanJob
    -sweeping atomic.Bool
    -denied sync.Map
    -scanners scannerStatus
    -sbomGen SBOMGenerator
    -sbomDone sbomState
    -originDone sbomState
    -scanned sbomState
    -trust trustStore
    -history scanHistory
    +runScheduler(ctx)
    +runWorker(ctx)
    +handleWebhook(rw, r)
    +handleScanTrigger(ctx) HandlerFunc
    -sweep(ctx, skipFresh)
    -queueRepo(ctx, repo, skipFresh)
    -listRepositories(ctx) []Repository
    -listPackages(ctx, repo, filter, fn)
    -resolveJob(ctx, job) ScanJob
    -triggerScan(ctx, job)
    -scanImage(ctx, job)
    -scanOne(ctx, job)
    -requestScan(ctx, job) int
    -rescanAfterSBOM(ctx, job) int
    -syncOrigin(ctx, job) bool
    -doWithRetry(ctx, req) http.Response
  }
  class ScanJob {
    +Repo string
    +Name string
    +Version string
    +Ecosystem string
    +ArtifactID string
    +Platform string
    +Index string
    +RowID string
    +ImagePath string
    +ImageMissing bool
    +SBOMAttached bool
    +SkipIfFresh bool
    +resolved() bool
    +String() string
  }
  class Repository {
    +Name string
    +Format string
    +RepoType string
    +UpstreamURL string
  }
  class PackageRow {
    +ID string
    +Name string
    +Version string
    +Format string
    +SHA256 string
    +Filename string
  }
  class WebhookPayload {
    +Event string
    +Repository string
    +Artifact struct
    +Package struct
  }
  class scannerStatus {
    -checkedAt time.Time
    -ready map[string]bool
    +isReady(name) bool
    +invalidate()
  }
}

namespace config_go {
  class configSource {
    <<func(key) string>>
    +str(key, fallback) string
    +boolean(key, fallback) bool
    +integer(key, fallback) int
    +duration(key, fallback) Duration
    +secret(key) string
  }
}

namespace fresh_go {
  class scanHistory {
    -repos map[string]map[string][]pastScan
    +reset()
  }
  class pastScan {
    -scanner string
    -scannedAt time.Time
  }
}

namespace sbom_go {
  class SBOMGenerator {
    <<interface>>
    +Generate(ctx, ref) []byte
    +Attach(ctx, imageRepo, digest, sbom) string
  }
  class syftGenerator {
    -registry string
    -insecure bool
    -username string
    -token string
    -platform v1.Platform
  }
  class sbomState {
    -done map[string]bool
    +claim(key) bool
    +release(key)
    +reset()
  }
  class sbomReport {
    +ID string
    +ArtifactID string
    +ComponentCount int
    +Format string
  }
  class attachResult {
    +Subject string
    +ReferrerDigest string
    +Created bool
  }
  class sbomComponent {
    +Name string
    +Version string
    +PURL string
  }
  class buildKitStatement {
    -platformDigest string
    -predicateType string
    -raw []byte
    -predicate []byte
  }
  class pushRecord {
    -at map[string]time.Time
    +add(digest)
    +has(digest) bool
  }
  class referrerBlob {
    -data []byte
    -mediaType string
    -annotations map[string]string
  }
}

namespace origin_go {
  class attachment {
    +Kind string
    +PredicateType string
    +Source string
    +Tag string
    +Digest string
    +Verified bool
    +VerifyNote string
    -layers []attLayer
    -rawSBOM []byte
  }
  class attLayer {
    -data []byte
    -mediaType string
    -annotations map[string]string
  }
  class inTotoStatement {
    +PredicateType string
    +Predicate RawMessage
  }
  class openVEXDoc {
    +Statements []statement
  }
  class vexStatement {
    +ArtifactID string
    +VulnID string
    +Status string
    +Justification string
  }
  class oaKeychain {
    -host string
    -token string
    +Resolve(resource) Authenticator
  }
}

namespace verify_go {
  class trustStore {
    -sources []trustKeySource
    -client http.Client
    -keys map[string]PublicKey
    +keysFor(ctx, origin) []PublicKey
  }
  class trustKeySource {
    +Prefix string
    +Source string
  }
  class dsseEnvelope {
    +PayloadType string
    +Payload string
    +Signatures []signature
  }
}

namespace transport_go {
  class realmFixTransport {
    <<http.RoundTripper>>
    -base http.RoundTripper
    -pinHost string
    +RoundTrip(req) http.Response
  }
}

ScannerWorker *-- Config
ScannerWorker *-- scannerStatus
ScannerWorker *-- "4" sbomState
ScannerWorker *-- scanHistory
ScannerWorker o-- SBOMGenerator
ScannerWorker o-- trustStore
ScannerWorker ..> ScanJob : queues, processes
ScannerWorker ..> Repository : lists
ScannerWorker ..> PackageRow : lists
ScannerWorker ..> WebhookPayload : decodes
ScannerWorker ..> attachment : syncOrigin
ScannerWorker ..> vexStatement : importVEX
ScannerWorker ..> sbomReport : openArtifactSBOM
ScannerWorker ..> buildKitStatement : importBuildKit
ScannerWorker ..> sbomComponent : componentsFromSBOM
configSource ..> Config : buildConfig
Config *-- trustKeySource
scanHistory *-- pastScan
SBOMGenerator <|.. syftGenerator
syftGenerator ..> realmFixTransport : registry auth
oaKeychain ..> realmFixTransport
syftGenerator ..> pushRecord : pushReferrer
pushRecord ..> referrerBlob
sbomReport ..> attachResult : attach
attachment *-- attLayer
attachment ..> inTotoStatement : decodeStatement
openVEXDoc ..> vexStatement : vexStatementsFrom
trustStore *-- trustKeySource
trustStore ..> dsseEnvelope : verifyLayer
```
