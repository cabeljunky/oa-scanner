---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
flow-id: flow-scheduled-sweep
id: "flow-scheduled-sweep"
title: "Scheduled and startup sweep"
---

# Scheduled and startup sweep

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>flow-scheduled-sweep</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>Scheduled and startup sweep</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>On startup and on every OA_SCAN_CRON tick all repositories are listed and one scan is queued per artifact.</td>
        </tr>
        </tbody>
    </table>
</div>

## Sequence Diagram
<p align="center">
  <img src="_diagrams/flow-scheduled-sweep-1.svg" alt="Diagram 1" />
</p>



## Controls
_No controls defined._

## Metadata
<p class="empty-message">No metadata defined.</p>
