---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
flow-id: flow-webhook-scan
id: "flow-webhook-scan"
title: "Scan on upload (webhook)"
---

# Scan on upload (webhook)

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>flow-webhook-scan</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>Scan on upload (webhook)</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>A pushed package is scanned as soon as OpenArtifact reports the upload.</td>
        </tr>
        </tbody>
    </table>
</div>

## Sequence Diagram
<p align="center">
  <img src="_diagrams/flow-webhook-scan-1.svg" alt="Diagram 1" />
</p>



## Controls
### Webhook Authenticity

The webhook is accepted only with a valid HMAC signature.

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
            <td><b>OAS CTL 001</b></td>
            <td>
                <table class="nested-table">
                        <tbody>
                        <tr>
                            <td><b>Requirement Url</b></td>
                            <td>
                                https://raw.githubusercontent.com/cabeljunky/oa-scanner/master/docs/calm/controls/webhook-authenticity.requirement.json
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Control Id</b></td>
                            <td>
                                OAS-CTL-001
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Name</b></td>
                            <td>
                                Webhook authenticity
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Description</b></td>
                            <td>
                                The webhook is accepted only with a valid HMAC signature.
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Algorithm</b></td>
                            <td>
                                HMAC-SHA256
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Headers</b></td>
                            <td>
                                X-Hub-Signature-256, 
                                X-OpenArtifact-Signature
                            </td>
                        </tr>
                        <tr>
                            <td><b>Secret Setting</b></td>
                            <td>
                                OA_WEBHOOK_SECRET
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
