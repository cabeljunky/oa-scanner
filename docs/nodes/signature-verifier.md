---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
node-id: signature-verifier
id: "signature-verifier"
title: "Signature verifier"
---

# Signature verifier

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>signature-verifier</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>Signature verifier</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>Checks cosign signatures and DSSE envelopes of origin attachments against the trusted keys of OA_TRUST_KEYS.</td>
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
  <img src="_diagrams/signature-verifier-1.svg" alt="Diagram 1" />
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
            <td>oa-scanner/verify.go</td>
        </tr>
        </tbody>
    </table>
</div>
