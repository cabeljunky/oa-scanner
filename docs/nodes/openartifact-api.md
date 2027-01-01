---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
node-id: openartifact-api
id: "openartifact-api"
title: "OpenArtifact REST API"
---

# OpenArtifact REST API

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>openartifact-api</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>OpenArtifact REST API</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>/api/v1: repositories, packages, vuln/scan, vuln/scans, vuln/scanners, license/scan, license/scans, sbom, sbom/generate, sbom/{id}/attach, artifacts/{id}/properties, vex/statements.</td>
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
            <td>openartifact-rest</td>
            <td>openartifact</td>
            <td>8080</td>
        </tr>
        <tr>
            <td>openartifact-webhook-out</td>
            <td></td>
            <td></td>
        </tr>
        </tbody>
    </table>
</div>

## Related Nodes
<p align="center">
  <img src="_diagrams/openartifact-api-1.svg" alt="Diagram 1" />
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
            <th>Runtime Container</th>
            <td>openartifact</td>
        </tr>
        </tbody>
    </table>
</div>
