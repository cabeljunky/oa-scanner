---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
relationship-id: worker-calls-api
id: "worker-calls-api"
title: "Worker Calls Api"
---

# Worker Calls Api

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>worker-calls-api</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>Resolves packages, reads scanner readiness and requests vuln/scan (also for the images and settings of Helm charts) and, with OA_SCAN_LICENSES, license/scan (Bearer OA_TOKEN, retries on 429/5xx).</td>
        </tr>
        <tr>
            <th>Protocol</th>
            <td>HTTP</td>
        </tr>
        </tbody>
    </table>
</div>

## Related Nodes
<p align="center">
  <img src="_diagrams/worker-calls-api-1.svg" alt="Diagram 1" />
</p>

## Controls
_No controls defined._

## Metadata
<p class="empty-message">No metadata defined.</p>
