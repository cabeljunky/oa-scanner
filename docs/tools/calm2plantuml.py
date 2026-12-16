#!/usr/bin/env python3
"""Generate PlantUML diagrams from a FINOS CALM (https://calm.finos.org) architecture.

Usage: calm2plantuml.py <architecture.json> <output-dir>

Writes:
  system-context.puml   top-level systems and actors (composed-of collapsed)
  system-components.puml every node, nested by composed-of, all connects/interacts
  deployment.puml       runtime containers and the networks they are deployed in
  sequence-<flow>.puml  one sequence diagram per CALM flow

Only the Python standard library is used.
"""

import json
import pathlib
import re
import sys
import textwrap

HEADER = """@startuml
!pragma layout smetana
skinparam shadowing false
skinparam defaultFontName Helvetica
skinparam roundCorner 8
skinparam ArrowColor #555555
skinparam rectangle {
  BorderColor #1f4e79
}
skinparam component {
  BackgroundColor #dbe9f6
  BorderColor #1f4e79
}
skinparam database {
  BackgroundColor #e8f4e5
}
skinparam file {
  BackgroundColor #fff6d5
}
skinparam cloud {
  BackgroundColor #f2f2f2
}
"""

SEQ_HEADER = """@startuml
skinparam shadowing false
skinparam defaultFontName Helvetica
skinparam sequenceMessageAlign left
skinparam responseMessageBelowArrow true
skinparam ParticipantBackgroundColor #dbe9f6
skinparam ParticipantBorderColor #1f4e79
"""


def alias(uid):
    return re.sub(r"[^A-Za-z0-9_]", "_", uid)


def wrap(text, width=32):
    return "\\n".join(textwrap.wrap(text, width)) if text else ""


def small(text, width=36):
    """Wrapped text in a smaller font; <size> does not span line breaks."""
    return "\\n".join(f"<size:10>{q(line)}</size>" for line in textwrap.wrap(text, width))


def q(text):
    return text.replace('"', "'")


class Model:
    def __init__(self, arch):
        self.arch = arch
        self.nodes = {n["unique-id"]: n for n in arch.get("nodes", [])}
        self.rels = {r["unique-id"]: r for r in arch.get("relationships", [])}
        self.children = {}  # composed-of container -> [nodes]
        self.parent = {}
        for r in arch.get("relationships", []):
            co = r["relationship-type"].get("composed-of")
            if co:
                self.children.setdefault(co["container"], []).extend(co["nodes"])
                for n in co["nodes"]:
                    self.parent[n] = co["container"]

    def top(self, uid):
        while uid in self.parent:
            uid = self.parent[uid]
        return uid

    def type(self, uid):
        return self.nodes[uid]["node-type"]

    def name(self, uid):
        return self.nodes[uid]["name"]

    def ends(self, rel):
        """Source and destination of a connects or interacts relationship."""
        rt = rel["relationship-type"]
        if "connects" in rt:
            c = rt["connects"]
            return c["source"], c["destination"]
        if "interacts" in rt:
            i = rt["interacts"]
            return {"node": i["actor"]}, {"node": i["nodes"][0]}
        return None, None

    def handler(self, ref):
        """The node that handles ref: the handled-by of its interface, if set."""
        uid = ref["node"]
        for itf in self.nodes[uid].get("interfaces", []):
            if itf["unique-id"] in (ref.get("interfaces") or []) and itf.get("handled-by"):
                return itf["handled-by"]
        return uid

    def flow_rels(self):
        for r in self.arch.get("relationships", []):
            rt = r["relationship-type"]
            if "connects" in rt:
                yield r, rt["connects"]["source"], [rt["connects"]["destination"]]
            elif "interacts" in rt:
                i = rt["interacts"]
                yield r, {"node": i["actor"]}, [{"node": n} for n in i["nodes"]]


def element(m, uid, label=None, stereotype=True):
    n = m.nodes[uid]
    t = n["node-type"]
    lbl = q(label or n["name"])
    st = f" <<{t}>>" if stereotype else ""
    kind = {
        "actor": "actor",
        "database": "database",
        "data-asset": "file",
        "network": "cloud",
        "component": "component",
        "service": "component",
    }.get(t, "rectangle")
    return f'{kind} "{lbl}" as {alias(uid)}{st}'


def system_context(m):
    out = [HEADER, f"title {q(m.arch['name'])}: system context (CALM)\n"]
    tops = []
    for uid in m.nodes:
        t = m.top(uid)
        if t not in tops and m.type(t) != "network":
            tops.append(t)
    for t in tops:
        n = m.nodes[t]
        if n["node-type"] == "actor":
            out.append(f'actor "{q(n["name"])}" as {alias(t)}')
        else:
            kind = "database" if n["node-type"] == "database" else "rectangle"
            out.append(f'{kind} "**{q(n["name"])}**\\n{small(n.get("description", ""), 40)}" as {alias(t)} <<{n["node-type"]}>>')
    out.append("")
    seen = {}
    for r, src, dsts in m.flow_rels():
        for dst in dsts:
            a, b = m.top(src["node"]), m.top(dst["node"])
            if a == b:
                continue
            seen.setdefault((a, b), set())
            if r.get("protocol"):
                seen[(a, b)].add(r["protocol"])
    for (a, b), protos in seen.items():
        label = ", ".join(sorted(protos))
        out.append(f"{alias(a)} --> {alias(b)}" + (f" : {label}" if label else ""))
    out.append("@enduml\n")
    return "\n".join(out)


def system_components(m):
    out = [HEADER, "left to right direction", f"title {q(m.arch['name'])}: system and components (CALM)\n"]

    def emit(uid, indent):
        pad = "  " * indent
        n = m.nodes[uid]
        kids = m.children.get(uid)
        if kids:
            out.append(f'{pad}rectangle "{q(n["name"])}" as {alias(uid)} <<{n["node-type"]}>> {{')
            for itf in n.get("interfaces", []):
                lbl = " ".join(x for x in (itf.get("method"), itf.get("path")) if x) or itf["unique-id"]
                out.append(f'{pad}  () "{q(lbl)}" as {alias(itf["unique-id"])}')
            for k in kids:
                emit(k, indent + 1)
            out.append(f"{pad}}}")
        else:
            out.append(pad + element(m, uid))

    for uid in m.nodes:
        if uid not in m.parent and m.type(uid) != "network":
            emit(uid, 0)
    out.append("")

    # Interfaces of containers are drawn as lollipops; link them to their handler.
    for uid, n in m.nodes.items():
        if uid in m.children:
            for itf in n.get("interfaces", []):
                if itf.get("handled-by"):
                    out.append(f"{alias(itf['unique-id'])} ..> {alias(itf['handled-by'])}")

    def endpoint(ref):
        uid = ref["node"]
        itfs = ref.get("interfaces") or []
        if uid in m.children and itfs:
            return alias(itfs[0])
        return alias(uid)

    for r, src, dsts in m.flow_rels():
        for dst in dsts:
            label = wrap(r.get("description", ""), 28)
            if r.get("protocol"):
                label = f"[{r['protocol']}] " + label
            arrow = "..>" if "interacts" in r["relationship-type"] else "-->"
            out.append(f"{endpoint(src)} {arrow} {endpoint(dst)} : {q(label)}")
    out.append("@enduml\n")
    return "\n".join(out)


def deployment(m):
    out = [HEADER, f"title {q(m.arch['name'])}: deployment (CALM deployed-in)\n"]
    nets = []
    members = {}  # runtime container -> set of networks
    names = {}
    for r in m.arch.get("relationships", []):
        d = r["relationship-type"].get("deployed-in")
        if not d:
            continue
        nets.append(d["container"])
        for uid in d["nodes"]:
            rc = m.nodes[uid].get("metadata", {}).get("runtime-container", uid)
            members.setdefault(rc, [])
            if d["container"] not in members[rc]:
                members[rc].append(d["container"])
            names.setdefault(rc, []).append(m.name(uid))
    out.append('node "Docker host (compose.yaml)" as host {')
    for net in nets:
        n = m.nodes[net]
        out.append(f'  cloud "**{q(n["name"])}**\\n{small(n.get("description", ""), 30)}" as {alias(net)}')
    for rc, parts in names.items():
        parts = list(dict.fromkeys(parts))
        lbl = rc + ("\\n<size:10>" + q(", ".join(parts)) + "</size>" if len(parts) > 1 else "")
        out.append(f'  node "{lbl}" as {alias("rc_" + rc)}')
    out.append("}")
    for rc, ns in members.items():
        for net in ns:
            out.append(f"{alias('rc_' + rc)} -- {alias(net)}")
    out.append("@enduml\n")
    return "\n".join(out)


def sequence(m, flow):
    out = [SEQ_HEADER, f"title {q(flow['name'])}", ""]
    if flow.get("description"):
        out.insert(3, f"caption {q(flow['description'])}")
    steps = sorted(flow["transitions"], key=lambda t: t["sequence-number"])
    parts = []
    lines = []
    for t in steps:
        r = m.rels[t["relationship-unique-id"]]
        src, dst = m.ends(r)
        a, b = m.handler(src), m.handler(dst)
        if t.get("direction") == "destination-to-source":
            a, b = b, a
            arrow = "-->"
        else:
            arrow = "->"
        for p in (a, b):
            if p not in parts:
                parts.append(p)
        lines.append(f"{alias(a)} {arrow} {alias(b)} : {t['sequence-number']}. {q(t['description'])}")
    for p in parts:
        kind = {
            "actor": "actor",
            "database": "database",
            "data-asset": "collections",
            "system": "boundary",
        }.get(m.type(p), "participant")
        if p == "scan-queue":
            kind = "queue"
        out.append(f'{kind} "{q(m.name(p))}" as {alias(p)}')
    out.append("")
    out.extend(lines)
    out.append("@enduml\n")
    return "\n".join(out)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    arch = json.loads(pathlib.Path(sys.argv[1]).read_text())
    outdir = pathlib.Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    m = Model(arch)
    files = {
        "system-context.puml": system_context(m),
        "system-components.puml": system_components(m),
        "deployment.puml": deployment(m),
    }
    for flow in arch.get("flows", []):
        name = flow["unique-id"].removeprefix("flow-")
        files[f"sequence-{name}.puml"] = sequence(m, flow)
    for name, body in files.items():
        (outdir / name).write_text(body)
        print(f"wrote {outdir / name}")


if __name__ == "__main__":
    main()
