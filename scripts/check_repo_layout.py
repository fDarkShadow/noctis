#!/usr/bin/env python3
"""Fail when a tracked entry sits at the repository root without being on the allow-list.

Backlog commits have, more than once, dropped scratch files (downloaded wheels, a local
`mocklib.py` shim) at the root. A legitimate new root entry needs a deliberate edit of
ALLOWED_ROOT below, so it shows up in review. Stray artifacts anywhere in the tree
(wheels, archives, bytecode, editor leftovers) are rejected too.
"""
import re
import subprocess
import sys

ALLOWED_ROOT = {
    ".cargo", ".claude", ".devcontainer", ".dockerignore", ".github", ".gitignore",
    "CHANGELOG.md", "CITATION.cff", "CLAUDE.md", "CODE_OF_CONDUCT.md", "CONTRIBUTING.md",
    "Cargo.lock", "Cargo.toml", "Dockerfile", "LICENSE", "README.md", "SECURITY.md",
    "assets", "automation", "cliff.toml", "docs", "examples", "infra", "schemas", "scripts", "src",
    "tests", ".gitattributes"
}
# Rejected anywhere in the tree.
STRAY = re.compile(r"(\.(whl|egg|pyc|pyo|orig|rej|bak|swp|tmp|core)|~)$")
# Rejected only at the root (archives / logs / captures can be legitimate test fixtures deeper down).
STRAY_ROOT = re.compile(r"^[^/]+\.(log|pcap|tar|tgz|tar\.gz|zip|rar|diff|patch)$")


def main() -> int:
    files = subprocess.check_output(["git", "ls-files", "-z"], text=True).split("\0")
    files = [f for f in files if f]
    errors = []
    for top in sorted({f.split("/", 1)[0] for f in files} - ALLOWED_ROOT):
        errors.append(f"unexpected root entry: {top} (move it into the right directory, or add it to ALLOWED_ROOT in scripts/check_repo_layout.py)")
    for f in files:
        if STRAY.search(f) or STRAY_ROOT.search(f):
            errors.append(f"stray artifact tracked: {f}")
    for e in errors:
        print(f"ERROR: {e}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
