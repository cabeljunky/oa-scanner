---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
flow-id: flow-origin-sync
id: "flow-origin-sync"
title: "Origin sync of a container image"
---

# Origin sync of a container image

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>flow-origin-sync</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>Origin sync of a container image</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>Before an image is scanned, its origin&#x27;s SBOM, signatures, attestations and VEX are verified and brought into OpenArtifact (OA_ORIGIN_SYNC).</td>
        </tr>
        </tbody>
    </table>
</div>

## Sequence Diagram
<p align="center">
  <img src="_diagrams/flow-origin-sync-1.svg" alt="Diagram 1" />
</p>



## Controls
### Supply Chain Verification

Unverified attachments are reported and not imported.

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
            <td><b>OAS CTL 004</b></td>
            <td>
                <table class="nested-table">
                        <tbody>
                        <tr>
                            <td><b>Requirement Url</b></td>
                            <td>
                                https://raw.githubusercontent.com/cabeljunky/oa-scanner/master/docs/calm/controls/supply-chain-verification.requirement.json
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Control Id</b></td>
                            <td>
                                OAS-CTL-004
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Name</b></td>
                            <td>
                                Supply-chain attachment verification
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Description</b></td>
                            <td>
                                Unverified attachments are reported and not imported.
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Enabled Setting</b></td>
                            <td>
                                OA_VERIFY_SIGNATURES
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Keys Setting</b></td>
                            <td>
                                OA_TRUST_KEYS
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Unsigned Setting</b></td>
                            <td>
                                OA_IMPORT_UNSIGNED
                                    </td>
                        </tr>
                        <tr>
                            <td><b>Formats</b></td>
                            <td>
                                cosign signature, 
                                DSSE envelope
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
