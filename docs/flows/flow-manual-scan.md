---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
flow-id: flow-manual-scan
id: "flow-manual-scan"
title: "Scan on request (POST /scan)"
---

# Scan on request (POST /scan)

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>flow-manual-scan</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>Scan on request (POST /scan)</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>An operator starts a sweep of all repositories, or of one with ?repo&#x3D;&lt;name&gt;.</td>
        </tr>
        </tbody>
    </table>
</div>

## Sequence Diagram
<p align="center">
  <img src="_diagrams/flow-manual-scan-1.svg" alt="Diagram 1" />
</p>



## Controls
### Trigger Authentication

Only callers with the trigger token can start a sweep.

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
            <td><b>OAS CTL 002</b></td>
            <td>
                <table class="nested-table">
                        <tbody>
                        <tr>
                            <td><b>Requirement Url</b></td>
                            <td>
                                https://raw.githubusercontent.com/cabeljunky/oa-scanner/master/docs/calm/controls/trigger-authentication.requirement.json
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Control Id</b></td>
                            <td>
                                OAS-CTL-002
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Name</b></td>
                            <td>
                                Scan trigger authentication
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Description</b></td>
                            <td>
                                Only callers with the trigger token can start a sweep.
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Scheme</b></td>
                            <td>
                                Bearer
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Secret Setting</b></td>
                            <td>
                                OA_TRIGGER_TOKEN
                                    </td>
                        </tr>
                        <tr>
                            <td><b>On Failure</b></td>
                            <td>
                                401
                                    </td>
                        </tr>
                        </tbody>
                    </table>
            </td>
        </tr>
        </tbody>
    </table>
</div>


## Metadata
<p class="empty-message">No metadata defined.</p>
