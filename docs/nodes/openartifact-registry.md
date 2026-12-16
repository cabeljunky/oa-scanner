---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
node-id: openartifact-registry
id: "openartifact-registry"
title: "OpenArtifact OCI registry"
---

# OpenArtifact OCI registry

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>openartifact-registry</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>OpenArtifact OCI registry</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>Docker/OCI registry (/v2) of the docker repositories. Ingests SBOMs and attestations pushed as OCI referrers or cosign tags.</td>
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
            <td>openartifact-oci</td>
            <td>openartifact</td>
            <td>8080</td>
        </tr>
        </tbody>
    </table>
</div>

## Related Nodes
<p align="center">
  <img src="_diagrams/openartifact-registry-1.svg" alt="Diagram 1" />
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
