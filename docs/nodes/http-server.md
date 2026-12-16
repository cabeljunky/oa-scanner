---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
node-id: http-server
id: "http-server"
title: "HTTP server"
---

# HTTP server

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>http-server</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>HTTP server</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>net/http ServeMux with handleWebhook, handleScanTrigger and /healthz.</td>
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
  <img src="_diagrams/http-server-1.svg" alt="Diagram 1" />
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
            <td>oa-scanner/main.go: handleWebhook, handleScanTrigger</td>
        </tr>
        </tbody>
    </table>
</div>
