#!/usr/bin/env python3
"""Feed tree integrity: sha256 lockfile + uid uniqueness + resolvable includes +
no `{{...}}` template in a step field the engine reads literally + `general/`
feeds use one of the agreed categories, and every feed's category is in the shared
vocabulary (see CLAUDE.md, "TestDef (YAML)") + no `condition:` / `code:` reads a
stored result through a flattened `<store_as>_<field>` name (use `<store_as>.<field>`).

Run via `task feeds-check` (from infra/). Pass --write to regenerate the lockfile
after an intentional feed edit — do that as part of the same commit, never separately.
"""
import glob
import hashlib
import json
import os
import re
import sys

import yaml

REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), ".."))
FEEDS_DIR = os.path.join(REPO_ROOT, "tests", "vulnerabilities")
LOCKFILE_PATH = os.path.join(FEEDS_DIR, ".feed-shas.json")


def feed_paths() -> list[str]:
    return sorted(glob.glob(os.path.join(FEEDS_DIR, "**", "*.yaml"), recursive=True))


def sha256_of(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def current_hashes() -> dict[str, str]:
    return {
        os.path.relpath(p, FEEDS_DIR): sha256_of(p)
        for p in feed_paths()
    }


def load_lockfile() -> dict[str, str]:
    if not os.path.isfile(LOCKFILE_PATH):
        return {}
    with open(LOCKFILE_PATH) as f:
        return json.load(f)


def check_uid_uniqueness(paths: list[str]) -> list[str]:
    errors = []
    seen: dict[str, str] = {}
    for path in paths:
        with open(path) as f:
            content = f.read()
        m = re.search(r"^uid:\s*(\S+)", content, re.MULTILINE)
        if not m:
            errors.append(f"{os.path.relpath(path, REPO_ROOT)}: no uid field found")
            continue
        uid = m.group(1)
        rel = os.path.relpath(path, REPO_ROOT)
        if uid in seen:
            errors.append(f"duplicate uid {uid}: {seen[uid]} and {rel}")
        else:
            seen[uid] = rel
    return errors


def check_includes(paths: list[str]) -> list[str]:
    """Every `includes:` entry must point to an existing file.

    The engine resolves includes relative to the including feed's directory and
    *skips the whole feed* (with only a log warning) when one is missing — so a
    broken path silently disables the check. Catch it here instead.
    """
    errors = []
    for path in paths:
        with open(path) as f:
            lines = f.read().splitlines()
        entries: list[str] = []
        in_block = False
        for line in lines:
            inline = re.match(r"^includes:\s*\[(.*)\]\s*(#.*)?$", line)
            if inline:
                entries += [e.strip().strip("'\"") for e in inline.group(1).split(",") if e.strip()]
                continue
            if re.match(r"^includes:\s*(#.*)?$", line):
                in_block = True
                continue
            if in_block:
                item = re.match(r"^\s+-\s+['\"]?([^'\"#]+?)['\"]?\s*(#.*)?$", line)
                if item:
                    entries.append(item.group(1))
                elif line.strip() and not line.lstrip().startswith("#"):
                    in_block = False
        rel = os.path.relpath(path, REPO_ROOT)
        for inc in entries:
            target = os.path.normpath(os.path.join(os.path.dirname(path), inc))
            if not os.path.isfile(target):
                errors.append(
                    f"{rel}: include `{inc}` not found (resolves to "
                    f"{os.path.relpath(target, REPO_ROOT)}) — includes are relative to the feed file"
                )
    return errors


# Step fields the engine reads as literal text — it never runs them through the
# `{{var}}` template engine. A template there is sent / matched verbatim and the step
# silently misbehaves (e.g. `method: "{{http_method}}"` used to go out as the HTTP
# method itself). Keep this list in sync with src/engine/actions/*.rs.
LITERAL_STEP_FIELDS = ("id", "action", "store_as", "source", "pattern", "var_name", "handle", "line_ending")
_LITERAL_RE = re.compile(
    r"^\s+(?:-\s+)?(" + "|".join(LITERAL_STEP_FIELDS) + r"):\s*(.*\{\{.*)$"
)


def check_literal_fields(paths: list[str]) -> list[str]:
    errors = []
    for path in paths:
        rel = os.path.relpath(path, REPO_ROOT)
        with open(path) as f:
            for n, line in enumerate(f, 1):
                m = _LITERAL_RE.match(line)
                if m and not line.lstrip().startswith("#"):
                    errors.append(
                        f"{rel}:{n}: `{m.group(1)}:` is not templated by the engine, "
                        f"so `{m.group(2).strip()}` would be used verbatim"
                    )
    return errors


def common_paths() -> list[str]:
    return sorted(glob.glob(os.path.join(REPO_ROOT, "tests", "common", "*.yaml")))


# `filters.exclude_categories` is an exact-string match, so a synonym escapes it.
# The vocabulary lives in the schema's `category` enum (single source of truth).
SCHEMA_PATH = os.path.join(REPO_ROOT, "schemas", "feed.schema.json")
with open(SCHEMA_PATH) as _f:
    CATEGORIES = set(json.load(_f)["properties"]["category"]["enum"])
GENERAL_CATEGORIES = {"exposure", "hardening", "default-credentials"}
assert GENERAL_CATEGORIES <= CATEGORIES, "general/ categories must be in the schema enum"
# A top-level `category:` line: quoted or bare scalar, optional trailing comment.
_CATEGORY_RE = re.compile(
    r"""^category:[ \t]*(?:"([^"\n]*)"|'([^'\n]*)'|([^\s#'"][^#\n]*?))?[ \t]*(?:#.*)?$""",
    re.MULTILINE,
)


def check_categories(paths: list[str]) -> list[str]:
    errors = []
    general = os.path.join(FEEDS_DIR, "general") + os.sep
    for path in paths:
        with open(path) as f:
            m = _CATEGORY_RE.search(f.read())
        rel = os.path.relpath(path, FEEDS_DIR)
        in_general = path.startswith(general)
        cat = None
        if m:
            cat = next((g for g in m.groups() if g is not None), None)
            if cat is not None and cat.strip() in ("", "~", "null"):
                cat = None if cat.strip() != "" else ""
        if cat is None:
            if in_general:
                errors.append(f"{rel}: general/ feed has no category")
            continue
        if in_general and cat not in GENERAL_CATEGORIES:
            errors.append(
                f"{rel}: category {cat!r} — general/ feeds use one of {sorted(GENERAL_CATEGORIES)}"
            )
        elif cat not in CATEGORIES:
            errors.append(
                f"{rel}: unknown category {cat!r} — use one of {sorted(CATEGORIES)} "
                "(or extend the schema enum and CLAUDE.md if a new group is really needed)"
            )
    return errors


# A stored result is exposed to Rhai under its `store_as` name only — its fields
# are reached with dot notation (`resp.status`). The engine never flattens them
# into `resp_status`, so such a name is undefined, the Rhai error is swallowed as
# "condition false" and the guarded step / finding silently never fires (#1103).
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_ASSIGN_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)")
_STRING_RE = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|`[^`]*`")
_COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)


def _strip(expr: str) -> str:
    """Drop string literals and comments so only code identifiers remain."""
    return _COMMENT_RE.sub(" ", _STRING_RE.sub('""', expr))


def _var_refs(expr: str) -> set[str]:
    """Identifiers read as variables: not a field after `.` (`sig.smi_enabled`),
    not a key of a `#{ key: ... }` map literal."""
    code = _strip(expr)
    refs = set()
    for m in _IDENT_RE.finditer(code):
        before = code[:m.start()].rstrip()
        after = code[m.end():]
        if before.endswith(".") or re.match(r"\s*:(?!:)", after):
            continue
        refs.add(m.group(0))
    return refs


def _walk(node, fn):
    if isinstance(node, dict):
        fn(node)
        for v in node.values():
            _walk(v, fn)
    elif isinstance(node, list):
        for v in node:
            _walk(v, fn)


def _load_with_includes(path: str) -> list:
    docs = []
    with open(path) as f:
        doc = yaml.safe_load(f)
    docs.append(doc)
    if isinstance(doc, dict):
        for inc in doc.get("includes") or []:
            target = os.path.normpath(os.path.join(os.path.dirname(path), inc))
            if os.path.isfile(target):  # a missing include is check_includes' job
                docs.extend(_load_with_includes(target))
    return docs


def check_flattened_result_refs(paths: list[str]) -> list[str]:
    errors = []
    for path in paths:
        rel = os.path.relpath(path, REPO_ROOT)
        docs = _load_with_includes(path)
        stored: set[str] = set()
        defined: set[str] = set()
        exprs: list[tuple[str, str]] = []

        def collect(d):
            if isinstance(d.get("store_as"), str):
                stored.add(d["store_as"])
                defined.add(d["store_as"])
            if isinstance(d.get("var_name"), str):
                defined.add(d["var_name"])
            if isinstance(d.get("loop"), dict) and isinstance(d["loop"].get("var"), str):
                defined.add(d["loop"]["var"])
            for key in ("vars", "set_vars"):
                if isinstance(d.get(key), dict):
                    defined.update(str(k).replace(".", "_") for k in d[key])
            for key in ("condition", "code"):
                if isinstance(d.get(key), str):
                    exprs.append((key, d[key]))

        for doc in docs:
            _walk(doc, collect)
        for _, expr in exprs:
            defined.update(_ASSIGN_RE.findall(_strip(expr)))

        # Only the including feed's own expressions are reported; an include's
        # expressions are checked when the include itself is.
        own: list[tuple[str, str]] = []
        _walk(docs[0], lambda d: own.extend(
            (k, d[k]) for k in ("condition", "code") if isinstance(d.get(k), str)
        ))
        for key, expr in own:
            for ident in sorted(_var_refs(expr)):
                if ident in defined:
                    continue
                for name in stored:
                    if ident.startswith(name + "_"):
                        field = ident[len(name) + 1:]
                        errors.append(
                            f"{rel}: `{key}:` reads `{ident}`, which the engine never defines — "
                            f"a stored result's fields are reached with dot notation: "
                            f"`{name}.{field}`"
                        )
                        break
    return errors


def main() -> int:
    write = "--write" in sys.argv

    hashes = current_hashes()
    if write:
        with open(LOCKFILE_PATH, "w") as f:
            json.dump(hashes, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"Wrote {LOCKFILE_PATH} ({len(hashes)} feeds).")

    lock = load_lockfile()
    errors = []

    for rel, sha in hashes.items():
        if rel not in lock:
            errors.append(f"{rel}: new feed not in lockfile — run `task feeds-check -- --write`")
        elif lock[rel] != sha:
            errors.append(f"{rel}: content changed without updating the lockfile")
    for rel in lock:
        if rel not in hashes:
            errors.append(f"{rel}: in lockfile but file no longer exists")

    errors.extend(check_uid_uniqueness(feed_paths()))
    errors.extend(check_includes(feed_paths()))
    errors.extend(check_literal_fields(feed_paths() + common_paths()))
    errors.extend(check_categories(feed_paths()))
    errors.extend(check_flattened_result_refs(feed_paths() + common_paths()))

    if errors:
        print(f"feeds-check: {len(errors)} problem(s):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"feeds-check: {len(hashes)} feeds, lockfile in sync, no duplicate uids, all includes resolve, no literal-field templates, categories valid, no flattened stored-result refs.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
