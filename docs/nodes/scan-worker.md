---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
node-id: scan-worker
id: "scan-worker"
title: "Scan worker"
---

# Scan worker

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>scan-worker</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>Scan worker</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>Takes jobs from the queue, resolves them, expands multi-platform images, requests the scan (waiting for a slot on HTTP 429) and falls back to SBOM generation on 422 no_sbom.</td>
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
  <img src="_diagrams/scan-worker-1.svg" alt="Diagram 1" />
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
            <td>oa-scanner/main.go: runWorker, triggerScan, scanOne, requestScan; oa-scanner/platforms.go</td>
        </tr>
        </tbody>
    </table>
</div>
