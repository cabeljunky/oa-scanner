---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
node-id: scheduler
id: "scheduler"
title: "Scheduler"
---

# Scheduler

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>scheduler</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>Scheduler</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>Startup sweep (skips artifacts scanned after the last cron run) and the cron sweep (OA_SCAN_CRON, robfig/cron, SkipIfStillRunning).</td>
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
  <img src="_diagrams/scheduler-1.svg" alt="Diagram 1" />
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
            <td>oa-scanner/main.go: runScheduler, sweep, queueRepo; oa-scanner/fresh.go</td>
        </tr>
        </tbody>
    </table>
</div>
