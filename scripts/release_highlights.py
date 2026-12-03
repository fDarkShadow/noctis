#!/usr/bin/env python3
"""Print the highlights block that opens a GitHub Release's notes.

Counts feeds / distinct CVEs / products in the working tree and in the previous
release tag, so the notes lead with what grew instead of the first changelog
group. release.yml puts this block above the git-cliff changelog.

    python3 scripts/release_highlights.py --tag v0.4.0            # previous tag found by git
    python3 scripts/release_highlights.py --tag v0.4.0 --prev v0.3.0
"""
from __future__ import annotations

import argparse
import glob
import io
import os
import subprocess
import tarfile

import yaml

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
SITE = "https://fdarkshadow.github.io/noctis"


def count(docs: dict[str, str]) -> tuple[int, int, int]:
    """(feeds, distinct CVEs, products) from {path: yaml text}."""
    cves: set[str] = set()
    products: set[str] = set()
    for path, text in docs.items():
        products.add(path.split("/")[-2])
        cves.update(str(c) for c in (yaml.safe_load(text) or {}).get("cves") or [])
    return len(docs), len(cves), len(products)


def current() -> dict[str, str]:
    out = {}
    for p in glob.glob(os.path.join(ROOT, "tests", "vulnerabilities", "*", "*.yaml")):
        with open(p, encoding="utf-8") as fh:
            out[os.path.relpath(p, ROOT)] = fh.read()
    return out


def at(tag: str) -> dict[str, str]:
    raw = subprocess.run(["git", "archive", tag, "tests/vulnerabilities"], cwd=ROOT,
                         check=True, capture_output=True).stdout
    out = {}
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        for m in tar.getmembers():
            parts = m.name.split("/")
            if m.isfile() and len(parts) == 4 and m.name.endswith(".yaml"):
                out[m.name] = tar.extractfile(m).read().decode("utf-8")
    return out


def previous_tag(tag: str) -> str | None:
    r = subprocess.run(["git", "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", f"{tag}^"],
                       cwd=ROOT, capture_output=True, text=True)
    return r.stdout.strip() or None


def delta(now: int, before: int | None) -> str:
    return f" (+{now - before})" if before is not None and now > before else ""


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tag", required=True, help="the tag being released, e.g. v0.4.0")
    ap.add_argument("--prev", help="previous release tag (default: found with git describe)")
    args = ap.parse_args()

    prev = args.prev or previous_tag(args.tag)
    feeds, cves, products = count(current())
    pf = pc = pp = None
    if prev:
        pf, pc, pp = count(at(prev))
    version = args.tag.lstrip("v")

    print(f"**{feeds} vulnerability tests**{delta(feeds, pf)} · "
          f"**{cves} distinct CVEs**{delta(cves, pc)} · "
          f"{products} products{delta(products, pp)}" + (f", compared with {prev}" if prev else ""))
    print()
    print(f"[Feed catalog]({SITE}/feeds/) · [CVE index]({SITE}/feeds/cves.html) · "
          f"[Documentation]({SITE}/) · [noctis vs Nuclei & OpenVAS]({SITE}/comparison.html)")
    print()
    print("```sh")
    print(f"docker pull ghcr.io/fdarkshadow/noctis:{version}")
    print("```")
    print()


if __name__ == "__main__":
    main()
