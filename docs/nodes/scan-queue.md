---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
node-id: scan-queue
id: "scan-queue"
title: "Scan queue"
---

# Scan queue

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>scan-queue</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>Scan queue</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>Buffered Go channel of ScanJob (capacity 2000). Full queue drops webhook jobs with a warning.</td>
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
  <img src="_diagrams/scan-queue-1.svg" alt="Diagram 1" />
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
            <td>oa-scanner/main.go: ScannerWorker.queue</td>
        </tr>
        </tbody>
    </table>
</div>
