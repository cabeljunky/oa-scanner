---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
node-id: oa-scanner
id: "oa-scanner"
title: "oa-scanner"
---

# oa-scanner

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>oa-scanner</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>oa-scanner</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>Go service (single static binary in a hardened container). Listens on :9090 for webhooks and scan triggers, runs one sweep at a time and works through a scan queue with one worker.</td>
        </tr>
        <tr>
            <th>Node Type</th>
            <td>service</td>
        </tr>
        </tbody>
    </table>
</div>

## Interfaces
<div class="table-container">
    <table>
        <thead>
        <tr>
            <th>Unique Id</th>
            <th>Host</th>
            <th>Port</th>
        </tr>
        </thead>
        <tbody>
        <tr>
            <td>oa-scanner-webhook</td>
            <td></td>
            <td>9090</td>
        </tr>
        <tr>
            <td>oa-scanner-scan</td>
            <td></td>
            <td>9090</td>
        </tr>
        <tr>
            <td>oa-scanner-healthz</td>
            <td></td>
            <td>9090</td>
        </tr>
        </tbody>
    </table>
</div>

## Related Nodes
<p align="center">
  <img src="_diagrams/oa-scanner-1.svg" alt="Diagram 1" />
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
            <th>Image</th>
            <td>ghcr.io/cabeljunky/oa-scanner</td>
        </tr>
        <tr>
            <th>Source</th>
            <td>oa-scanner/main.go</td>
        </tr>
        <tr>
            <th>Runtime Container</th>
            <td>oa-scanner</td>
        </tr>
        </tbody>
    </table>
</div>
