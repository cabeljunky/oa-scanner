#!/usr/bin/env python3
"""Moves the output of `calm docify` into docs/ (standard library only).

Usage: postprocess.py <build-dir> <docs-dir>

<build-dir>/site/docs  the CALM pages (default docify templates)
<build-dir>/uml        the pages of tooling/templates (class diagram, flow)

1. Removes the previously generated pages from <docs-dir> (GENERATED), so a
   node or relationship removed from the model leaves no stale page.
2. Copies the new pages in; the Docusaurus scaffolding of the site
   (package.json, docusaurus.config.js, sidebars.js, static/) is dropped.
3. Rewrites the front matter paths to the CALM model (architecture,
   url-to-local-file-mapping) relative to each page's new place.
4. Replaces the random id Mermaid gives every SVG (diagram-<random>) with one
   derived from the file name, so an unchanged model renders identical files.
"""

import os
import pathlib
import re
import shutil
import sys

GENERATED = ["index.md", "_diagrams", "nodes", "relationships", "flows", "uml"]
MODEL = {
    "architecture": "calm/oa-scanner.architecture.json",
    "url-to-local-file-mapping": "calm/url-mapping.json",
}


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    build, docs = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])

    for name in GENERATED:
        p = docs / name
        if p.is_dir():
            shutil.rmtree(p)
        elif p.exists():
            p.unlink()

    site = build / "site" / "docs"
    for name in GENERATED:
        src = site / name if name != "uml" else build / "uml"
        if src.is_dir():
            shutil.copytree(src, docs / name)
        elif src.exists():
            shutil.copy2(src, docs / name)

    pages = svgs = 0
    for name in GENERATED:
        root = docs / name
        files = [root] if root.is_file() else sorted(root.rglob("*"))
        for f in files:
            if f.suffix == ".md":
                fix_front_matter(f, docs)
                pages += 1
            elif f.suffix == ".svg":
                stable_svg_id(f)
                svgs += 1
    print(f"CALM docs: {pages} pages, {svgs} diagrams in {docs}")


def fix_front_matter(page, docs):
    text = page.read_text()
    if not text.startswith("---\n"):
        return
    end = text.index("\n---", 4)
    head, body = text[:end], text[end:]
    for key, target in MODEL.items():
        rel = os.path.relpath(docs / target, page.parent)
        head = re.sub(rf"^{key}: .*$", f"{key}: {rel}", head, flags=re.M)
    page.write_text(head + body)


def stable_svg_id(svg):
    text = svg.read_text()
    m = re.search(r'<svg[^>]*\bid="(diagram-[a-z0-9]+)"', text)
    if m:
        stable = "diagram-" + re.sub(r"[^A-Za-z0-9-]", "-", svg.stem)
        # The id is followed by "-", "_", '"' or ")" (e.g. diagram-x_flowchart-v2-pointEnd).
        svg.write_text(re.sub(re.escape(m.group(1)) + r"(?![a-z0-9])", stable, text))


if __name__ == "__main__":
    main()
