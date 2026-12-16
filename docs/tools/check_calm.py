#!/usr/bin/env python3
"""Consistency checks of a FINOS CALM 1.0 architecture, standard library only.

Usage: check_calm.py <architecture.json>

Checks the required fields, the enums of CALM 1.0 (protocol, flow direction)
and that every node, interface and relationship reference resolves. For full
JSON-schema validation use the CALM CLI:

    npx @finos/calm-cli validate -a docs/calm/oa-scanner.architecture.json
"""

import json
import sys

PROTOCOLS = {"HTTP", "HTTPS", "FTP", "SFTP", "JDBC", "WebSocket", "SocketIO", "LDAP", "AMQP", "TLS", "mTLS", "TCP"}
DIRECTIONS = {"source-to-destination", "destination-to-source"}
REL_TYPES = {"interacts", "connects", "deployed-in", "composed-of", "options"}


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    arch = json.load(open(sys.argv[1]))
    errors = []

    def need(obj, keys, where):
        for k in keys:
            if k not in obj:
                errors.append(f"{where}: missing '{k}'")

    nodes, interfaces = {}, {}
    for n in arch.get("nodes", []):
        need(n, ["unique-id", "node-type", "name", "description"], f"node {n.get('unique-id')}")
        if n["unique-id"] in nodes:
            errors.append(f"duplicate node id {n['unique-id']}")
        nodes[n["unique-id"]] = n
        for i in n.get("interfaces", []):
            need(i, ["unique-id"], f"interface of {n['unique-id']}")
            interfaces.setdefault(n["unique-id"], set()).add(i["unique-id"])

    def node_ref(ref, where):
        if ref.get("node") not in nodes:
            errors.append(f"{where}: unknown node {ref.get('node')}")
            return
        for i in ref.get("interfaces", []):
            if i not in interfaces.get(ref["node"], set()):
                errors.append(f"{where}: node {ref['node']} has no interface {i}")

    rels = {}
    for r in arch.get("relationships", []):
        where = f"relationship {r.get('unique-id')}"
        need(r, ["unique-id", "relationship-type"], where)
        rels[r["unique-id"]] = r
        rt = r["relationship-type"]
        kinds = REL_TYPES & set(rt)
        if len(kinds) != 1:
            errors.append(f"{where}: needs exactly one of {sorted(REL_TYPES)}")
        if "protocol" in r and r["protocol"] not in PROTOCOLS:
            errors.append(f"{where}: protocol {r['protocol']} is not a CALM 1.0 protocol")
        if "connects" in rt:
            node_ref(rt["connects"]["source"], where)
            node_ref(rt["connects"]["destination"], where)
        if "interacts" in rt:
            for uid in [rt["interacts"]["actor"], *rt["interacts"]["nodes"]]:
                node_ref({"node": uid}, where)
        for k in ("deployed-in", "composed-of"):
            if k in rt:
                for uid in [rt[k]["container"], *rt[k]["nodes"]]:
                    node_ref({"node": uid}, where)

    for f in arch.get("flows", []):
        where = f"flow {f.get('unique-id')}"
        need(f, ["unique-id", "name", "description", "transitions"], where)
        seqs = []
        for t in f.get("transitions", []):
            need(t, ["relationship-unique-id", "sequence-number", "description"], where)
            if t["relationship-unique-id"] not in rels:
                errors.append(f"{where}: unknown relationship {t['relationship-unique-id']}")
            if t.get("direction", "source-to-destination") not in DIRECTIONS:
                errors.append(f"{where}: bad direction {t['direction']}")
            seqs.append(t["sequence-number"])
        if len(seqs) != len(set(seqs)):
            errors.append(f"{where}: duplicate sequence numbers")

    for name, ctl in {**arch.get("controls", {}), **{k: v for f in arch.get("flows", []) for k, v in f.get("controls", {}).items()}}.items():
        need(ctl, ["description", "requirements"], f"control {name}")
        for req in ctl.get("requirements", []):
            if "requirement-url" not in req or ("config" in req) == ("config-url" in req):
                errors.append(f"control {name}: requirement needs requirement-url and one of config / config-url")

    if errors:
        print("\n".join(errors))
        sys.exit(1)
    print(f"OK: {len(nodes)} nodes, {len(rels)} relationships, {len(arch.get('flows', []))} flows")


if __name__ == "__main__":
    main()
