---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
node-id: config-watcher
id: "config-watcher"
title: "Config loader and watcher"
---

# Config loader and watcher

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>config-watcher</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>Config loader and watcher</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>Loads config/oa-scanner.yaml (wins over environment variables) and re-executes the process when the file changes (fsnotify + poll).</td>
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
  <img src="_diagrams/config-watcher-1.svg" alt="Diagram 1" />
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
            <td>oa-scanner/config.go</td>
        </tr>
        </tbody>
    </table>
</div>
