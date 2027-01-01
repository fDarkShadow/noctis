#!/usr/bin/env python3
"""Feed tree integrity: sha256 lockfile + uid uniqueness + resolvable includes +
no `{{...}}` template in a step field the engine reads literally or in a
`condition:` (Rhai, never interpolated — #2409) + `general/`
feeds use one of the agreed categories, and every feed's category is in the shared
vocabulary (see CLAUDE.md, "TestDef (YAML)") + every feed sets `category:` and
`description:` (legacy exception: CATEGORY_EXEMPT) + no NASL / OpenVAS / OID
provenance in `name`, `description` or finding prose (it is published as-is) + no `condition:` / `code:` reads a
stored result through a flattened `<store_as>_<field>` name (use `<store_as>.<field>`) +
no duplicate mapping key in a feed, an inventory or a playbook (YAML keeps the last
one silently — a missing host-name line once merged two inventory hosts into one).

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


class _DupKeyLoader(yaml.SafeLoader):
    """SafeLoader that records duplicate mapping keys instead of keeping the last."""


def _construct_mapping_no_dups(loader, node, deep=False):
    seen = {}
    for key_node, _ in node.value:
        try:
            key = loader.construct_object(key_node, deep=True)
            hash(key)
        except Exception:
            continue
        if key in seen:
            loader.dup_keys.append((key, seen[key], key_node.start_mark.line + 1))
        else:
            seen[key] = key_node.start_mark.line + 1
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_DupKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping_no_dups
)


def infra_yaml_paths() -> list[str]:
    infra = os.path.join(REPO_ROOT, "infra")
    return sorted(
        glob.glob(os.path.join(infra, "inventories", "**", "*.yml"), recursive=True)
        + glob.glob(os.path.join(infra, "playbooks", "*.yml"))
    )


def check_duplicate_keys(paths: list[str]) -> list[str]:
    errors = []
    for path in paths:
        rel = os.path.relpath(path, REPO_ROOT)
        with open(path) as f:
            loader = _DupKeyLoader(f)
            loader.dup_keys = []
            try:
                loader.get_single_data()
            except yaml.YAMLError as e:
                errors.append(f"{rel}: YAML parse error: {e}")
                continue
            finally:
                loader.dispose()
        for key, first, again in loader.dup_keys:
            errors.append(
                f"{rel}:{again}: duplicate key `{key}` (first at line {first}) — "
                "YAML keeps only the last one; a missing host-name line?"
            )
    return errors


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


def _condition_template_nodes(node):
    """Yield `(key, node)` for every `condition:` / `over_expr:` scalar (both Rhai)
    holding a `{{` template, at any depth."""
    if isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            if (
                isinstance(key, yaml.ScalarNode)
                and key.value in ("condition", "over_expr")
                and isinstance(value, yaml.ScalarNode)
                and "{{" in value.value
            ):
                yield key.value, value
            yield from _condition_template_nodes(value)
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            yield from _condition_template_nodes(item)


def check_condition_templates(paths: list[str]) -> list[str]:
    """`condition:` (step or `on_match` / `on_failure`) is Rhai evaluated as written —
    never template-interpolated, so that a target-controlled value can't be spliced
    into the expression (#2409). Every variable is already in Rhai scope: write
    `body.contains(token)`, not `body.contains("{{token}}")`. Walks the YAML so a
    block-scalar condition is caught too."""
    errors = []
    for path in paths:
        rel = os.path.relpath(path, REPO_ROOT)
        try:
            with open(path) as f:
                root = yaml.compose(f, Loader=yaml.SafeLoader)
        except yaml.YAMLError:
            continue  # reported by the other checks
        for key, node in _condition_template_nodes(root):
            errors.append(
                f"{rel}:{node.start_mark.line + 1}: `{key}:` is evaluated as Rhai, never "
                f"template-interpolated — reference the variable directly instead of "
                f"`{node.value.strip()}` (#2409)"
            )
    return errors


def common_paths() -> list[str]:
    return sorted(
        glob.glob(os.path.join(REPO_ROOT, "tests", "common", "*.yaml"))
        + glob.glob(os.path.join(REPO_ROOT, "tests", "detectors", "*.yaml"))
    )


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


# Feeds no category fits; every other feed must set one (the catalog filters and
# `filters.exclude_categories` only see feeds that carry a category).
CATEGORY_EXEMPT = {
    "servu/CVE-2026-28318.yaml",  # denial of service, version check
    "sunway-forcecontrol/sunway-forcecontrol-netserver-dos.yaml",  # denial of service, crash proof
    "lightftp/CVE-2024-11144.yaml",  # denial of service, behaviour check
}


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
            elif rel not in CATEGORY_EXEMPT:
                errors.append(f"{rel}: no category — set one of {sorted(CATEGORIES)}")
            continue
        if rel in CATEGORY_EXEMPT:
            errors.append(f"{rel}: has a category now — remove it from CATEGORY_EXEMPT")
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


def check_descriptions(paths: list[str]) -> list[str]:
    """Every feed has a non-empty `description:` (it is the text of its catalog page)."""
    errors = []
    for path in paths:
        try:
            with open(path, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh) or {}
        except yaml.YAMLError:
            continue  # reported by check_flattened_result_refs
        if not str(doc.get("description") or "").strip():
            errors.append(f"{os.path.relpath(path, FEEDS_DIR)}: no description — say what the feed detects and how")
    return errors


# Feed prose is published as-is (catalog page, meta description, API findings): it says
# what the test does, never where it was ported from. Provenance belongs in the `#`
# header comment and `references:`, which this check does not read.
_PROVENANCE_RE = re.compile(
    r"\bNASL\b|\.nasl\b|\bOpenVAS\b|\bGreenbone\b|1\.3\.6\.1\.4\.1\.25623(?!\d)"
    r"|\bported\s+from\b|\bport(?:é|e)e?s?\s+depuis\b",
    re.IGNORECASE,
)
# A feed about the OpenVAS / Greenbone product itself may name it.
_PROVENANCE_PRODUCT_DIRS = ("openvas", "greenbone", "gvm")
_PRODUCT_NAME_RE = re.compile(r"\b(?:OpenVAS|Greenbone)\b", re.IGNORECASE)
_FINDING_PROSE_KEYS = ("title", "description", "remediation")


def _prose_fields(doc: dict) -> list[tuple[str, str]]:
    """(label, text) for the feed's `name` / `description` and every finding's prose."""
    out = [(k, doc[k]) for k in ("name", "description") if isinstance(doc.get(k), str)]

    def visit(node, step_id: str):
        if isinstance(node, dict):
            step_id = str(node.get("id") or step_id)
            finding = node.get("finding")
            if isinstance(finding, dict):
                out.extend((f"step {step_id} finding.{k}", finding[k])
                           for k in _FINDING_PROSE_KEYS if isinstance(finding.get(k), str))
            for v in node.values():
                visit(v, step_id)
        elif isinstance(node, list):
            for item in node:
                visit(item, step_id)

    visit(doc.get("steps") or [], "steps")
    return out


def check_provenance(paths: list[str]) -> list[str]:
    """No NASL / OpenVAS / Greenbone / OID provenance in published feed prose."""
    errors = []
    for path in paths:
        try:
            with open(path, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh) or {}
        except yaml.YAMLError:
            continue  # reported by check_flattened_result_refs
        if not isinstance(doc, dict):
            continue
        rel = os.path.relpath(path, FEEDS_DIR)
        product = rel.split(os.sep)[0].lower()
        allow_product = any(d in product for d in _PROVENANCE_PRODUCT_DIRS)
        for label, text in _prose_fields(doc):
            for m in _PROVENANCE_RE.finditer(text):
                if allow_product and _PRODUCT_NAME_RE.fullmatch(m.group(0)):
                    continue
                errors.append(
                    f"{rel}: `{label}` mentions {m.group(0)!r} — feed prose is published as-is; "
                    "describe what the test sends and what confirms it, and keep the provenance "
                    "in the `#` header comment / `references:`"
                )
                break
    return errors


_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
# Comments and string literals in one left-to-right pass, so a quote inside a
# comment (`// don't`) can't open a fake string that hides the code after it.
_NOISE_RE = re.compile(
    r"//[^\n]*|/\*.*?\*/|\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|`[^`]*`", re.DOTALL
)


def _strip(expr: str) -> str:
    """Blank out comments and string literals so only code identifiers remain."""
    return _NOISE_RE.sub(lambda m: " " if m.group(0)[0] == "/" else '""', expr)


def _var_refs(expr: str) -> set[str]:
    """Identifiers read as variables: not a field after `.` / `?.`
    (`sig.smi_enabled`), not a key of a `#{ key: ... }` map literal. An
    identifier after a range (`0..n`) is still a variable read."""
    code = _strip(expr)
    # Names a script declares itself (`let x`, `const x`, `for x in`) are its own
    # locals. They never persist to later steps, so they only count in this expr.
    local = set(re.findall(r"\b(?:let|const|for)\s+([A-Za-z_][A-Za-z0-9_]*)", code))
    refs = set()
    for m in _IDENT_RE.finditer(code):
        before = code[:m.start()].rstrip()
        after = code[m.end():]
        if before.endswith(".") and not before.endswith(".."):
            continue
        if re.match(r"\s*:(?!:)", after):
            continue
        refs.add(m.group(0))
    return refs - local


def _walk(node, fn):
    if isinstance(node, dict):
        fn(node)
        for v in node.values():
            _walk(v, fn)
    elif isinstance(node, list):
        for v in node:
            _walk(v, fn)


def _load_with_includes(path: str, seen: set[str] | None = None) -> list:
    """The feed's document first, then its includes (recursively). Cycles,
    non-string entries and missing files are skipped — the engine loader and
    check_includes report those."""
    seen = set() if seen is None else seen
    real = os.path.realpath(path)
    if real in seen:
        return []
    seen.add(real)
    with open(path) as f:
        doc = yaml.safe_load(f)
    docs = [doc]
    incs = doc.get("includes") if isinstance(doc, dict) else None
    for inc in incs if isinstance(incs, list) else []:
        if not isinstance(inc, str):
            continue
        target = os.path.normpath(os.path.join(os.path.dirname(path), inc))
        if os.path.isfile(target):
            docs.extend(_load_with_includes(target, seen))
    return docs


def check_flattened_result_refs(paths: list[str]) -> list[str]:
    """A stored result is in Rhai scope under its `store_as` name only, and a
    `source:` is resolved as a dot path — the engine never flattens fields into
    `resp_status`. Such a name is undefined: in a `condition:` the step / finding
    silently never fires, in `code:` the test errors, and as a `source:` the
    literal `{{resp_body}}` text is matched (a false positive with `negate`) (#1103)."""
    errors = []
    for path in paths:
        rel = os.path.relpath(path, REPO_ROOT)
        try:
            docs = _load_with_includes(path)
        except yaml.YAMLError as e:
            errors.append(f"{rel}: YAML parse error: {e}")
            continue
        stored: set[str] = set()
        defined: set[str] = set()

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

        for doc in docs:
            _walk(doc, collect)

        def flattened(ident: str):
            if ident in defined:
                return None
            for name in sorted(stored, key=len, reverse=True):
                if ident.startswith(name + "_"):
                    return f"{name}.{ident[len(name) + 1:]}"
            return None

        # Only the feed's own fields are reported; an include is checked on its own.
        own: list[tuple[str, set[str]]] = []

        def refs(d):
            for k in ("condition", "code", "over_expr"):
                if isinstance(d.get(k), str):
                    own.append((k, _var_refs(d[k])))
            if isinstance(d.get("source"), str):
                own.append(("source", {re.split(r"[.\[]", d["source"].strip(), maxsplit=1)[0]}))

        _walk(docs[0], refs)
        for key, idents in own:
            for ident in sorted(idents):
                fix = flattened(ident)
                if fix:
                    errors.append(
                        f"{rel}: `{key}:` reads `{ident}`, which the engine never defines — "
                        f"a stored result's fields are reached with dot notation: `{fix}`"
                    )
    return errors


def check_set_var_comment(paths: list[str]) -> list[str]:
    """`var_value: #{ ... }` is not a Rhai map: in YAML `#` starts a comment, so
    the variable is set to `()` and reading a field of it aborts the test."""
    errors = []
    for path in paths:
        rel = os.path.relpath(path, REPO_ROOT)
        with open(path) as f:
            for i, line in enumerate(f, 1):
                if re.match(r"\s*(- )?var_value:\s*#", line):
                    errors.append(
                        f"{rel}:{i}: `var_value: #...` is a YAML comment, the value is empty: "
                        f"write a YAML map, `{{key: value}}`"
                    )
    return errors


LOOP_SOURCES = ("over", "over_expr", "count")


def check_loop_sources(paths: list[str]) -> list[str]:
    """A `loop:` takes exactly one of `over`, `over_expr` and `count`: with two, the
    engine silently uses the first (`over` > `over_expr` > `count`); with none it skips
    the step with only a log warning."""
    errors = []
    for path in paths:
        rel = os.path.relpath(path, REPO_ROOT)
        try:
            with open(path) as f:
                doc = yaml.safe_load(f)
        except yaml.YAMLError:
            continue  # reported by the other checks
        found: list[list[str]] = []

        def visit(d):
            if isinstance(d.get("loop"), dict):
                found.append([k for k in LOOP_SOURCES if k in d["loop"]])

        _walk(doc, visit)
        for keys in found:
            if len(keys) != 1:
                errors.append(
                    f"{rel}: a `loop:` needs exactly one of `over`, `over_expr` and `count`, "
                    f"found {', '.join(f'`{k}`' for k in keys) if keys else 'none'}"
                )
    return errors


_REGEX_FNS = {"ereg": 2, "egrep": 2, "eregmatch": 2, "ereg_replace": 3}
_STR_LIT_RE = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|`[^`]*`", re.DOTALL)


def _call_args(code: str, start: int) -> list[str] | None:
    """Top-level arguments of the call whose `(` is at `start`, or None when
    the parenthesis never closes. String literals and nested brackets are
    skipped, so a `,` inside them does not split."""
    args, depth, cur, i = [], 0, start + 1, start + 1
    while i < len(code):
        c = code[i]
        if c in "\"'`":
            m = _STR_LIT_RE.match(code, i)
            i = m.end() if m else i + 1
            continue
        if code.startswith("//", i):
            nl = code.find("\n", i)
            i = len(code) if nl < 0 else nl
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                args.append(code[cur:i].strip())
                return args
            depth -= 1
        elif c == "," and depth == 0:
            args.append(code[cur:i].strip())
            cur = i + 1
        i += 1
    return None


def check_regex_arg_order(paths: list[str]) -> list[str]:
    """`ereg` / `egrep` / `eregmatch` take `(pattern, string)` and
    `ereg_replace` `(pattern, replace, string)` (src/expr/builtins.rs). A call
    whose subject is a bare string literal while its pattern holds none is
    almost certainly swapped — `egrep(out, "login:")` matches the text against
    the literal and stays "" forever, silently killing the branch."""
    errors = []
    call_re = re.compile(r"(?<![A-Za-z0-9_.])(" + "|".join(_REGEX_FNS) + r")\s*\(")
    # Method-call form: `out.egrep("x")` is `egrep(out, "x")`.
    method_re = re.compile(r"\.\s*(ereg|egrep|eregmatch)\s*\(")
    for path in paths:
        rel = os.path.relpath(path, REPO_ROOT)
        try:
            with open(path) as f:
                doc = yaml.safe_load(f)
        except yaml.YAMLError as e:
            errors.append(f"{rel}: YAML parse error: {e}")
            continue
        found: list[tuple[str, str]] = []

        def visit(d):
            for k in ("condition", "code", "over_expr"):
                if isinstance(d.get(k), str):
                    found.append((k, d[k]))

        _walk(doc, visit)
        for key, code in found:
            for m in call_re.finditer(code):
                args = _call_args(code, m.end() - 1)
                if not args or len(args) < _REGEX_FNS[m.group(1)]:
                    continue
                pattern, subject = args[0], args[_REGEX_FNS[m.group(1)] - 1]
                if _STR_LIT_RE.fullmatch(subject) and not _STR_LIT_RE.search(pattern):
                    errors.append(
                        f"{rel}: `{key}:` calls `{m.group(1)}({pattern}, …{subject})` — the pattern "
                        f"comes first (`{m.group(1)}(pattern, string)`), so the literal {subject} "
                        f"looks like the regex: swap the arguments"
                    )
            for m in method_re.finditer(code):
                args = _call_args(code, m.end() - 1)
                if args and len(args) == 1 and _STR_LIT_RE.fullmatch(args[0]):
                    errors.append(
                        f"{rel}: `{key}:` calls `.{m.group(1)}({args[0]})` on a value — the method "
                        f"form passes the receiver as the pattern: write `{m.group(1)}({args[0]}, <text>)`"
                    )
    return errors


def check_negated_match_guard(paths: list[str]) -> list[str]:
    """A `match` with `negate: true` fires when its pattern is ABSENT from the
    source. When the step that should have stored that source failed (port
    closed, timeout, TLS error), the source resolves to its own literal
    `{{name.field}}` text, which lacks the pattern too: the feed reports a
    finding against a target that never answered (#1220). A plain match with a
    finding under `on_failure:` fails the same way. Both need a `condition:`
    (on the step or on that outcome) that proves the source was produced."""
    errors = []
    for path in paths:
        rel = os.path.relpath(path, REPO_ROOT)
        try:
            with open(path) as f:
                doc = yaml.safe_load(f)
        except yaml.YAMLError as e:
            errors.append(f"{rel}: YAML parse error: {e}")
            continue
        found: list[str] = []

        def guarded(*conds) -> bool:
            return any(isinstance(c, str) and c.strip() for c in conds)

        def visit(d):
            if d.get("action") != "match":
                return
            on_match = d.get("on_match") if isinstance(d.get("on_match"), dict) else {}
            on_failure = d.get("on_failure") if isinstance(d.get("on_failure"), dict) else {}
            # negate + on_match finding, or a plain match whose finding sits under
            # on_failure: both fire when the unresolved source "lacks" the pattern.
            if d.get("negate") is True:
                if not guarded(d.get("condition"), on_match.get("condition")):
                    found.append(str(d.get("id", "?")))
            elif d.get("negate") is not True and on_failure.get("finding") is not None:
                if not guarded(d.get("condition"), on_failure.get("condition")):
                    found.append(str(d.get("id", "?")))

        _walk(doc, visit)
        for step_id in found:
            errors.append(
                f"{rel}: step `{step_id}` reports a finding when its pattern is absent "
                f"(`negate: true`, or a finding under `on_failure:`) but has no `condition:` — "
                f"if the step that stores its `source:` fails, the unresolved template text "
                f"\"lacks\" the pattern and the finding fires anyway: guard it, e.g. "
                f"`condition: \"probe.status >= 200 && probe.status < 400\"`"
            )
    return errors


def check_http_tls_insecure(paths: list[str]) -> list[str]:
    """An `http_request` verifies the server certificate unless the step sets
    `tls_insecure: true`. A feed that runs on https services (or on every
    service) meets self-signed / private-CA certificates, so a step without it
    fails silently there: nothing is stored and the feed reports nothing (#2955,
    #6424). Such a step must set `tls_insecure: true`; an explicit
    `tls_insecure: false` is the opt-out for a feed that needs the check."""
    errors = []
    for path in paths:
        rel = os.path.relpath(path, REPO_ROOT)
        try:
            with open(path) as f:
                doc = yaml.safe_load(f)
        except yaml.YAMLError:
            continue  # reported by the other checks
        if not isinstance(doc, dict):
            continue
        services = doc.get("services")
        if services and "https" not in services:
            continue
        found: list[str] = []

        def visit(d):
            if d.get("action") == "http_request" and "tls_insecure" not in d:
                found.append(str(d.get("id", "?")))

        _walk(doc.get("steps"), visit)
        for step_id in found:
            errors.append(
                f"{rel}: `http_request` step `{step_id}` has no `tls_insecure` but the feed "
                f"runs on https services — a self-signed certificate makes it fail silently; "
                f"set `tls_insecure: true` (or an explicit `false` to opt out)"
            )
    return errors


def check_mock_entrypoint() -> list[str]:
    """A Python mock whose server.py imports `serve` from mocklib must call it,
    or its container exits at once and no inventory host can be tested (#6768)."""
    errors = []
    pattern = os.path.join(REPO_ROOT, "infra", "docker", "*", "server.py")
    for path in sorted(glob.glob(pattern)):
        with open(path) as f:
            src = f.read()
        if re.search(r"^\s*from\s+mocklib\s+import\b.*\bserve\b", src, re.M) and not re.search(r"\bserve\(", src):
            errors.append(
                f"{os.path.relpath(path, REPO_ROOT)}: imports `serve` from mocklib but never calls it — "
                f"the mock exits at once; add `if __name__ == \"__main__\": serve(Handler, HTTPServer)`"
            )
    return errors


def check_conflict_markers() -> list[str]:
    """Git conflict markers committed into a feed, mock, inventory or generated file break the
    build (the Nortel mock shipped with them on main, #7576)."""
    errors = []
    marker = re.compile(r"^(<<<<<<< |>>>>>>> )", re.M)
    for top in ("tests", "infra", "scripts", "schemas"):
        for root, _dirs, files in os.walk(os.path.join(REPO_ROOT, top)):
            for name in files:
                path = os.path.join(root, name)
                try:
                    with open(path, encoding="utf-8") as f:
                        src = f.read()
                except (UnicodeDecodeError, OSError):
                    continue
                if marker.search(src):
                    errors.append(f"{os.path.relpath(path, REPO_ROOT)}: unresolved git merge conflict markers")
    return errors


_STRIDX_VAR_RE = re.compile(r"(?<![A-Za-z0-9_.])([A-Za-z_]\w*)\s*=(?!=)\s*(?:[\w.]+\.)?stridx\s*\(")
_SUB_STRING_RE = re.compile(r"\.\s*sub_string\s*\(")


def check_byte_offset_sub_string(paths: list[str]) -> list[str]:
    """`stridx` returns a byte offset, Rhai's `sub_string` takes a character
    offset: on text with non-ASCII bytes before the cut the slice lands further
    down and can skip what the feed looks for (#10404: fixed WordPress plugins
    reported vulnerable). The byte-based builtin is `substr`."""
    errors = []
    for path in paths:
        rel = os.path.relpath(path, REPO_ROOT)
        try:
            with open(path) as f:
                text = f.read()
            if "sub_string" not in text:  # cheap pre-filter: parsing 11k feeds takes a minute
                continue
            doc = yaml.safe_load(text)
        except yaml.YAMLError as e:
            errors.append(f"{rel}: YAML parse error: {e}")
            continue
        found: list[tuple[str, str]] = []

        def visit(d):
            for k in ("condition", "code", "over_expr"):
                if isinstance(d.get(k), str):
                    found.append((k, d[k]))

        _walk(doc, visit)
        for key, src in found:
            code = _strip(src)
            offsets = set(_STRIDX_VAR_RE.findall(code))
            for m in _SUB_STRING_RE.finditer(code):
                args = _call_args(code, m.end() - 1) or []
                if any(
                    re.search(r"\bstridx\s*\(", a) or _var_refs(a) & offsets
                    for a in args
                ):
                    errors.append(
                        f"{rel}: `{key}:` calls `.sub_string({', '.join(args)})` with a `stridx` "
                        f"offset — `stridx` counts bytes, `sub_string` counts characters: "
                        f"use `substr(s, start)` / `substr(s, start, end_inclusive)`"
                    )
    return errors


_EREGMATCH_VAR_RE = re.compile(r"\b(\w+)\s*=\s*(?:if\b[^;{]*\{\s*)?eregmatch\s*\(")


def check_eregmatch_array_guard(paths: list[str]) -> list[str]:
    """`eregmatch` always returns an array, empty when nothing matches, so
    `type_of(m) == "array"` is always true: the following `m[1]` aborts the whole
    test on a reply without a match (#21107). Check the length instead."""
    errors = []
    for path in paths:
        rel = os.path.relpath(path, REPO_ROOT)
        try:
            with open(path) as f:
                text = f.read()
            if "eregmatch" not in text:  # cheap pre-filter, as above
                continue
            doc = yaml.safe_load(text)
        except yaml.YAMLError as e:
            errors.append(f"{rel}: YAML parse error: {e}")
            continue
        found: list[tuple[str, str]] = []

        def visit(d):
            for k in ("condition", "code", "over_expr"):
                if isinstance(d.get(k), str):
                    found.append((k, d[k]))

        _walk(doc, visit)
        for key, src in found:
            if re.search(r"\btype_of\s*\(\s*eregmatch\s*\(", src):
                errors.append(
                    f"{rel}: `{key}:` takes `type_of(eregmatch(...))`, which is always "
                    f'"array": use `eregmatch(...).len() > 0`'
                )
            for var in sorted(set(_EREGMATCH_VAR_RE.findall(src))):
                v = re.escape(var)
                # Fine only when the length is tested right there:
                # `type_of(m) == "array" && m.len() ...` / `!= "array" || m.len() ...`.
                bare = rf"""\btype_of\s*\(\s*{v}\s*\)\s*(==\s*"array"(?!\s*&&\s*{v}\.len\()|!=\s*"array"(?!\s*\|\|\s*{v}\.len\())"""
                if re.search(bare, src):
                    errors.append(
                        f"{rel}: `{key}:` tests `type_of({var})` alone, but `{var}` comes from "
                        f"`eregmatch`, which returns an array even without a match: "
                        f"test `{var}.len()`"
                    )
    return errors


def check_banner_backports(paths: list[str]) -> list[str]:
    """Distributions backport fixes and keep the upstream version: a feed that reads the
    version from an OpenSSH, Exim, ProFTPD or Apache banner must ask `distro_backport()` before reporting."""
    errors = []
    for path in paths:
        # A detection names the product and its version, it reports no flaw.
        if path.endswith("-detect.yaml"):
            continue
        with open(path) as f:
            text = f.read()
        # `OpenSSH_([0-9]…`: the version is being captured, not merely mentioned.
        captured = ("OpenSSH_([0-9]", "ESMTP Exim ([0-9]", "ProFTPD ([0-9]",
                    "Apache/([0-9]", "Apache/2\\\\.4\\\\.([0-9]", "mod_ssl/([0-9]",
                    "?/(1(\\\\.[0-9]", "mod_auth_pgsql(_sys)?)/([0-9]")
        if any(c in text for c in captured) and "distro_backport(" not in text:
            # A FreeBSD-only feed compares the date of the FreeBSD build suffix itself.
            if "FreeBSD-([0-9]" in text:
                continue
            errors.append(
                f"{os.path.relpath(path, REPO_ROOT)}: compares a banner version "
                f"without `distro_backport()` (backported fixes must not be reported)"
            )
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
    errors.extend(check_condition_templates(feed_paths() + common_paths()))
    errors.extend(check_set_var_comment(feed_paths() + common_paths()))
    errors.extend(check_categories(feed_paths()))
    errors.extend(check_descriptions(feed_paths()))
    errors.extend(check_provenance(feed_paths() + common_paths()))
    errors.extend(check_flattened_result_refs(feed_paths() + common_paths()))
    errors.extend(check_regex_arg_order(feed_paths() + common_paths()))
    errors.extend(check_byte_offset_sub_string(feed_paths() + common_paths()))
    errors.extend(check_eregmatch_array_guard(feed_paths() + common_paths()))
    errors.extend(check_banner_backports(feed_paths() + common_paths()))
    errors.extend(check_loop_sources(feed_paths() + common_paths()))
    errors.extend(check_negated_match_guard(feed_paths() + common_paths()))
    errors.extend(check_http_tls_insecure(feed_paths()))
    errors.extend(check_mock_entrypoint())
    errors.extend(check_conflict_markers())
    errors.extend(check_duplicate_keys(feed_paths() + common_paths() + infra_yaml_paths()))

    if errors:
        print(f"feeds-check: {len(errors)} problem(s):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"feeds-check: {len(hashes)} feeds, lockfile in sync, no duplicate uids, all includes resolve, no literal-field templates, no templates in conditions, categories + descriptions set, no NASL/OpenVAS provenance in feed prose, no flattened stored-result refs, regex builtins called pattern-first, no stridx byte offsets in sub_string, one source per loop, negated matches guarded, http_request steps set tls_insecure on https feeds, no duplicate YAML keys in feeds / inventories / playbooks, Python mocks start their server, no merge conflict markers.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
