---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
node-id: origin-sync
id: "origin-sync"
title: "Origin sync"
---

# Origin sync

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>origin-sync</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>Origin sync</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>Finds the origin of an image (proxy upstream_url or OA_ORIGINS), discovers cosign tags, OCI referrers and BuildKit attestations, verifies them and copies the missing ones; imports OpenVEX statements.</td>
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
  <img src="_diagrams/origin-sync-1.svg" alt="Diagram 1" />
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
            <td>oa-scanner/origin.go</td>
        </tr>
        </tbody>
    </table>
</div>
