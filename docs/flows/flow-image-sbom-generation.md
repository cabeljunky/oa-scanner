---
architecture: ../calm/oa-scanner.architecture.json
url-to-local-file-mapping: ../calm/url-mapping.json
flow-id: flow-image-sbom-generation
id: "flow-image-sbom-generation"
title: "Container image without SBOM"
---

# Container image without SBOM

## Details
<div class="table-container">
    <table>
        <tbody>
        <tr>
            <th>Unique Id</th>
            <td>flow-image-sbom-generation</td>
        </tr>
        <tr>
            <th>Name</th>
            <td>Container image without SBOM</td>
        </tr>
        <tr>
            <th>Description</th>
            <td>A docker scan answers 422 no_sbom: the generators of OA_SBOM_GENERATORS are tried in order until the scan finds an SBOM.</td>
        </tr>
        </tbody>
    </table>
</div>

## Sequence Diagram
<p align="center">
  <img src="_diagrams/flow-image-sbom-generation-1.svg" alt="Diagram 1" />
</p>



## Controls
_No controls defined._

## Metadata
<p class="empty-message">No metadata defined.</p>
