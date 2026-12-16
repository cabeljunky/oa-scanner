---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
node-id: sbom-generators
id: "sbom-generators"
title: "SBOM generators"
---

# SBOM generators

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>sbom-generators</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>SBOM generators</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>OA_SBOM_GENERATORS in order: &#x27;openartifact&#x27; (sbom/generate + attach) and &#x27;syft&#x27; (pull image, catalog, hand over via the dependencies property or push an OCI referrer). Also re-publishes BuildKit SBOM/provenance as referrers.</td>
        </tr>
        <tr>
            <th>Node Type</th>
            <td>component</td>
        </tr>
        </tbody>
    </table>
</div>

## Interfaces
<p class="empty-message">No interfaces defined.</p>

## Related Nodes
<p align="center">
  <img src="_diagrams/sbom-generators-1.svg" alt="Diagram 1" />
</p>

## Controls
_No controls defined._

## Metadata
<div class="table-container">
    <table>
        <thead>
        <tr>
            <th>Key</th>
            <th>Value</th>
        </tr>
        </thead>
        <tbody>
        <tr>
            <th>Source</th>
            <td>oa-scanner/oasbom.go, oa-scanner/sbom.go, oa-scanner/buildkit.go, oa-scanner/referrer.go</td>
        </tr>
        </tbody>
    </table>
</div>
