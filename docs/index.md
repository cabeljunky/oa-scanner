---
architecture: calm/oa-scanner.architecture.json
url-to-local-file-mapping: calm/url-mapping.json
id: index
title: Welcome to CALM Documentation
sidebar_position: 1
slug: /
---

# Welcome to CALM Documentation

This documentation is generated from the **CALM Architecture-as-Code** model.

## High Level Architecture
<p align="center">
  <img src="_diagrams/index-1.svg" alt="Diagram 1" />
</p>

## Nodes
- [Package publisher](nodes/package-publisher.md)
- [Operator](nodes/operator.md)
- [oa-scanner system](nodes/oa-scanner-system.md)
- [oa-scanner](nodes/oa-scanner.md)
- [HTTP server](nodes/http-server.md)
- [Scheduler](nodes/scheduler.md)
- [Scan queue](nodes/scan-queue.md)
- [Scan worker](nodes/scan-worker.md)
- [SBOM generators](nodes/sbom-generators.md)
- [Origin sync](nodes/origin-sync.md)
- [Signature verifier](nodes/signature-verifier.md)
- [Config loader and watcher](nodes/config-watcher.md)
- [config/oa-scanner.yaml](nodes/config-file.md)
- [Trusted public keys](nodes/trust-keys.md)
- [Temp volume (/tmp)](nodes/scanner-tmp.md)
- [OpenArtifact](nodes/openartifact-system.md)
- [OpenArtifact REST API](nodes/openartifact-api.md)
- [OpenArtifact OCI registry](nodes/openartifact-registry.md)
- [PostgreSQL](nodes/postgres.md)
- [Traefik](nodes/traefik.md)
- [Origin registries](nodes/origin-registries.md)
- [frontend network](nodes/frontend-network.md)
- [backend network](nodes/backend-network.md)
- [database network](nodes/database-network.md)

## Relationships
- [Oa Scanner System Composed Of](relationships/oa-scanner-system-composed-of.md)
- [Oa Scanner Composed Of](relationships/oa-scanner-composed-of.md)
- [Openartifact System Composed Of](relationships/openartifact-system-composed-of.md)
- [Publisher Pushes Packages](relationships/publisher-pushes-packages.md)
- [Traefik Forwards To Openartifact](relationships/traefik-forwards-to-openartifact.md)
- [Openartifact Sends Webhook](relationships/openartifact-sends-webhook.md)
- [Operator Triggers Scan](relationships/operator-triggers-scan.md)
- [Operator Edits Config](relationships/operator-edits-config.md)
- [Http Server Enqueues](relationships/http-server-enqueues.md)
- [Http Server Starts Sweep](relationships/http-server-starts-sweep.md)
- [Scheduler Enqueues](relationships/scheduler-enqueues.md)
- [Worker Consumes Queue](relationships/worker-consumes-queue.md)
- [Worker Uses Origin Sync](relationships/worker-uses-origin-sync.md)
- [Worker Uses Sbom Generators](relationships/worker-uses-sbom-generators.md)
- [Origin Sync Uses Verifier](relationships/origin-sync-uses-verifier.md)
- [Config Watcher Reads Config](relationships/config-watcher-reads-config.md)
- [Scheduler Calls Api](relationships/scheduler-calls-api.md)
- [Worker Calls Api](relationships/worker-calls-api.md)
- [Worker Reads Registry](relationships/worker-reads-registry.md)
- [Sbom Generators Call Api](relationships/sbom-generators-call-api.md)
- [Sbom Generators Use Registry](relationships/sbom-generators-use-registry.md)
- [Sbom Generators Use Tmp](relationships/sbom-generators-use-tmp.md)
- [Origin Sync Reads Origin](relationships/origin-sync-reads-origin.md)
- [Origin Sync Copies To Registry](relationships/origin-sync-copies-to-registry.md)
- [Origin Sync Imports Vex](relationships/origin-sync-imports-vex.md)
- [Verifier Loads Keys](relationships/verifier-loads-keys.md)
- [Openartifact Uses Database](relationships/openartifact-uses-database.md)
- [Openartifact Proxies Upstream](relationships/openartifact-proxies-upstream.md)
- [Frontend Network Deployment](relationships/frontend-network-deployment.md)
- [Backend Network Deployment](relationships/backend-network-deployment.md)
- [Database Network Deployment](relationships/database-network-deployment.md)

## Flows
- [Scan on upload (webhook)](flows/flow-webhook-scan.md)
- [Scheduled and startup sweep](flows/flow-scheduled-sweep.md)
- [Scan on request (POST /scan)](flows/flow-manual-scan.md)
- [Container image without SBOM](flows/flow-image-sbom-generation.md)
- [Origin sync of a container image](flows/flow-origin-sync.md)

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
            <th>Version</th>
            <td>1.0.0</td>
        </tr>
        <tr>
            <th>Calm Version</th>
            <td>1.0</td>
        </tr>
        <tr>
            <th>Source</th>
            <td>https://github.com/cabeljunky/oa-scanner</td>
        </tr>
        <tr>
            <th>Language</th>
            <td>Go</td>
        </tr>
        <tr>
            <th>Deployment</th>
            <td>compose.yaml (profiles: default, openartifact, traefik)</td>
        </tr>
        </tbody>
    </table>
</div>

## ADRs
_No ADRs defined._
