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
one silently — a missing host-name line once merged two inventory hosts into one) +
no parameter, variable or result field the engine does not know.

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
                    code = _strip(d[k])
                    # a called name is a function (`wp_hide_core_version(…)`), not a variable
                    own.append((k, {i for i in _var_refs(d[k]) if re.search(rf"(?<!\w){i}(?!\w)(?!\s*!?\()", code)}))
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


# What each action reads (src/engine/actions/*.rs). Serde drops an unknown key and the engine
# ignores a known one its action never reads: either way the feed does less than it says.
_COMMON = {"id", "action", "condition", "loop"}
_OUTCOMES = {"on_success", "on_failure"}
_NET = {"store_as", "port", "timeout_secs"} | _OUTCOMES
_SOCK = {"store_as", "handle", "timeout_secs"} | _OUTCOMES
STEP_PARAMS = {
    "http_request": _NET | {"path", "method", "headers", "body", "follow_redirects", "tls_insecure", "http_version"},
    "http_crawl": {"store_as", "port", "bodies"} | _OUTCOMES,
    "tcp_connect": _NET | {"send"},
    "tls_check": _NET,
    "ssh_check": _NET,
    "ssh_exec": _NET | {"username", "password", "credentials", "command"},
    "snmp_get": _NET | {"community", "communities", "oids"},
    "tcp_dialogue": _NET | {"tls", "read_banner", "line_ending", "commands", "send_hex"},
    "tcp_open": _NET | {"handle", "tls", "read_banner", "reserved_source_port"},
    "tcp_send": _SOCK | {"send", "send_hex", "reply_framing"},
    "tcp_starttls": _SOCK,
    "tcp_close": {"handle", "on_success"},
    "tcp_syn": _NET | {"window"},
    "tcp_syn_ttl": {"store_as", "port", "ttl_min", "ttl_max", "timeout_ms"} | _OUTCOMES,
    "udp_probe": _NET | {"send", "send_hex", "source_port"},
    "match": {"store_as", "source", "pattern", "negate", "case_insensitive", "on_match", "on_failure"},
    "script": {"store_as", "code"},
    "wait_oob": {"store_as", "oob_timeout_secs"} | _OUTCOMES,
    "set_var": {"var_name", "var_value"},
    "sleep": {"duration_ms"},
}
# Declared in `Step` but read by no action.
UNREAD_STEP_FIELDS = {"auth_methods"}

with open(SCHEMA_PATH) as _f:
    _SCHEMA = json.load(_f)
_TOP_PARAMS = set(_SCHEMA["properties"])
_LOOP_PARAMS = set(_SCHEMA["$defs"]["loop_config"]["properties"])
_OUTCOME_PARAMS = set(_SCHEMA["$defs"]["outcome"]["properties"])
_FINDING_PARAMS = set(_SCHEMA["$defs"]["finding_spec"]["properties"])


class _FeedLoader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    """Booleans as the engine reads them (YAML 1.2): `yes` / `no` stay strings."""


_FeedLoader.yaml_implicit_resolvers = {
    k: [(tag, rx) for tag, rx in v if tag != "tag:yaml.org,2002:bool"]
    for k, v in _FeedLoader.yaml_implicit_resolvers.items()
}
_FeedLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF")
)
_DOC_CACHE: dict[str, object] = {}


def _doc(path: str):
    if path not in _DOC_CACHE:
        with open(path, encoding="utf-8") as f:
            try:
                _DOC_CACHE[path] = yaml.load(f, Loader=_FeedLoader)
            except yaml.YAMLError:
                _DOC_CACHE[path] = None  # reported by the other checks
    return _DOC_CACHE[path]


def _dicts(value) -> list[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def check_unknown_params(paths: list[str]) -> list[str]:
    """Every key of a feed, a step, a loop, an outcome and a finding is one the engine reads."""
    errors = []
    with open(os.path.join(REPO_ROOT, "src", "model", "step.rs"), encoding="utf-8") as f:
        struct = re.search(r"pub struct Step \{(.*?)\n\}", f.read(), re.S).group(1)
    known = _COMMON | UNREAD_STEP_FIELDS | set().union(*STEP_PARAMS.values())
    for field in re.findall(r"^    pub (\w+):", struct, re.M):
        field = "loop" if field == "loop_cfg" else field
        if field not in known:
            errors.append(f"src/model/step.rs: new step field `{field}` — add it to STEP_PARAMS in scripts/check_feeds.py")

    for path in paths:
        doc = _doc(path)
        if not isinstance(doc, dict):
            continue
        rel = os.path.relpath(path, REPO_ROOT)

        def report(where, mapping, allowed):
            if isinstance(mapping, dict):
                for key in mapping:
                    if key not in allowed:
                        errors.append(
                            f"{rel}: {where}unknown parameter `{key}` — the engine ignores it "
                            f"(accepted here: {', '.join(sorted(allowed))})"
                        )

        report("", doc, _TOP_PARAMS)
        for step in _dicts(doc.get("steps")):
            action = step.get("action")
            where = f"step `{step.get('id', '?')}` ({action}): "
            if action not in STEP_PARAMS:
                errors.append(f"{rel}: {where}unknown action")
                continue
            report(where, step, _COMMON | STEP_PARAMS[action])
            report(where + "`loop:` ", step.get("loop"), _LOOP_PARAMS)
            for name in ("on_success", "on_failure", "on_match"):
                outcome = step.get(name)
                report(f"{where}`{name}:` ", outcome, _OUTCOME_PARAMS)
                if isinstance(outcome, dict):
                    report(f"{where}`{name}.finding:` ", outcome.get("finding"), _FINDING_PARAMS)
    return errors


# Variables the engine sets itself (src/engine/context.rs).
BUILTIN_VARS = {
    "target_host", "target_port", "port", "scheme", "oob_token", "oob_enabled", "oob_host",
    "oob_port", "oob_url", "cred_enabled", "cred_username", "cred_password", "cred_token",
    "service_ports",
}
# Step fields run through the `{{var}}` engine, besides a finding's `evidence`.
_TEMPLATED_FIELDS = (
    "path", "method", "headers", "body", "port", "send", "send_hex", "username", "password",
    "credentials", "command", "community", "communities", "oids", "commands", "handle", "line_ending",
)
# The struct each action stores under `store_as` (src/checks/).
_RESULT_STRUCTS = {
    "http_request": "HttpResult", "tcp_connect": "TcpResult", "tls_check": "TlsResult",
    "ssh_check": "SshResult", "ssh_exec": "SshResult", "snmp_get": "SnmpResult",
    "tcp_dialogue": "DialogueResult", "tcp_open": "OpenResult", "tcp_send": "SendResult",
    "tcp_starttls": "StartTlsResult", "tcp_syn": "SynResult", "tcp_syn_ttl": "SynTtlResult",
    "udp_probe": "UdpResult", "match": "MatchResult", "http_crawl": "CrawlResult",
}
# The OOB callback payload is built with `json!` (src/oob/mod.rs).
_OOB_FIELDS = {"protocol", "method", "remote_addr", "headers", "query", "body"}
_RHAI_WORDS = set(
    "_ let const if else for in while loop break continue return true false fn switch try "
    "catch throw this do until is_def_var".split()
)
_TEMPLATE_RE = re.compile(r"\{\{([^}]+)\}\}")


def _result_fields() -> dict[str, set[str]]:
    structs = {}
    for path in glob.glob(os.path.join(REPO_ROOT, "src", "**", "*.rs"), recursive=True):
        with open(path, encoding="utf-8") as f:
            for name, body in re.findall(r"pub struct (\w+(?:Result)) \{(.*?)\n\}", f.read(), re.S):
                structs[name] = set(re.findall(r"^\s*pub (\w+):", body, re.M))
    fields = {action: structs[name] for action, name in _RESULT_STRUCTS.items()}
    fields["wait_oob"] = _OOB_FIELDS
    return fields


def _rhai_locals(code: str) -> set[str]:
    local = set(re.findall(r"\b(?:let|const|for|catch\s*\()\s*\(?\s*([A-Za-z_]\w*)", code))
    for m in re.finditer(r"\bfor\s*\(\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)", code):
        local.update(m.groups())
    for params in re.findall(r"\|([^|\n]*)\||\bfn\s+\w+\s*\(([^)]*)\)", code):
        local.update(re.findall(r"[A-Za-z_]\w*", " ".join(params)))
    return local


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def check_unknown_names(paths: list[str]) -> list[str]:
    """Every variable a feed reads is one something sets, and every `<store_as>.<field>` is a
    field that result has. Otherwise a `condition:` is silently false and a template fails."""
    errors = []
    results = _result_fields()
    for path in paths:
        doc = _doc(path)
        if not isinstance(doc, dict):
            continue
        rel = os.path.relpath(path, REPO_ROOT)
        docs = [doc]
        if doc.get("includes"):
            try:
                docs = [d for d in _load_with_includes(path) if isinstance(d, dict)]
            except yaml.YAMLError:
                pass  # reported by the other checks
        defined = set(BUILTIN_VARS)
        writers: dict[str, set[str]] = {}
        # Keys of the maps a `set_var` / `set_vars` / `vars:` gives a name.
        set_keys: dict[str, set[str]] = {}

        def collect(d):
            if isinstance(d.get("store_as"), str):
                writers.setdefault(d["store_as"], set()).add(str(d.get("action")))
            if isinstance(d.get("var_name"), str):
                writers.setdefault(d["var_name"], set()).add("set_var")
                if isinstance(d.get("var_value"), dict):
                    set_keys.setdefault(d["var_name"], set()).update(map(str, d["var_value"]))
            if isinstance(d.get("loop"), dict) and isinstance(d["loop"].get("var"), str):
                writers.setdefault(d["loop"]["var"], set()).add("loop")
            for key in ("vars", "set_vars"):
                if isinstance(d.get(key), dict):
                    for name, value in d[key].items():
                        writers.setdefault(str(name), set()).add("set_var")
                        if isinstance(value, dict):
                            set_keys.setdefault(str(name), set()).update(map(str, value))

        for d in docs:
            _walk(d, collect)
        defined |= set(writers)

        def field(where, name, attr):
            # A `set_var` giving a default before `store_as` does not hide the result's fields.
            actions = writers.get(name, set()) - {"set_var"}
            if not actions or not actions <= results.keys():
                return
            if attr not in set_keys.get(name, ()) and not any(attr in results[a] for a in actions):
                known = sorted(set().union(*(results[a] for a in actions)))
                errors.append(
                    f"{rel}: {where} reads unknown parameter `{name}.{attr}` — the result of "
                    f"{'/'.join(sorted(actions))} has: {', '.join(known)}"
                )

        def reference(where, ref):
            name, _, rest = ref.strip().partition(".")
            if name not in defined:
                errors.append(f"{rel}: {where} reads unknown variable `{ref.strip()}` — nothing sets `{name}`")
            elif rest:
                field(where, name, re.split(r"[.\[]", rest, maxsplit=1)[0])

        for step in _dicts(doc.get("steps")):
            where = f"step `{step.get('id', '?')}`"
            templated = [step.get(k) for k in _TEMPLATED_FIELDS]
            prose = [step.get("var_value")]
            exprs = [("condition", step.get("condition")), ("code", step.get("code"))]
            if isinstance(step.get("loop"), dict):
                exprs.append(("over_expr", step["loop"].get("over_expr")))
            for name in ("on_success", "on_failure", "on_match"):
                outcome = step.get(name)
                if isinstance(outcome, dict):
                    exprs.append((f"{name}.condition", outcome.get("condition")))
                    finding = outcome.get("finding")
                    if isinstance(finding, dict):
                        templated.append(finding.get("evidence"))
                        prose.extend(finding.get(k) for k in _FINDING_PROSE_KEYS)
                    prose.append(outcome.get("set_vars"))
            for text in _strings(templated):
                for ref in _TEMPLATE_RE.findall(text):
                    reference(where, ref)
            # These may hold literal braces (a payload quoted in a description): only what
            # reads as a variable name, outside backticks, is one.
            for text in _strings(prose):
                for ref in _TEMPLATE_RE.findall(re.sub(r"`[^`]*`", "", text)):  # quoted syntax
                    if re.fullmatch(r"\s*[A-Za-z_]\w*(?:\.\w+)*\s*", ref):
                        reference(where, ref)
            # A `source:` that is not shaped like a name is a fixed evidence text.
            source = step.get("source")
            if isinstance(source, str):
                name, _, rest = source.strip().partition(".")
                if rest and name in defined:
                    field(f"{where} `source:`", name, re.split(r"[.\[]", rest, maxsplit=1)[0])
                elif re.fullmatch(r"[A-Za-z_]\w*", name):
                    reference(f"{where} `source:`", source)
            for key, src in exprs:
                if not isinstance(src, str):
                    continue
                code = _strip(src)
                local = _rhai_locals(code)
                for ident in sorted(_var_refs(src) - local - defined - _RHAI_WORDS):
                    # A called name is a function (Rhai reports an unknown one itself),
                    # a name before `:` is a map key.
                    if re.search(rf"(?<!\w)(?<!(?<!\.)\.){ident}(?!\w)(?!\s*(?:!?\(|:(?!:)))", code):
                        errors.append(
                            f"{rel}: {where} `{key}:` reads unknown variable `{ident}` — nothing sets it"
                        )
                for name, attr in re.findall(r"(?<![\w.])([A-Za-z_]\w*)\??\.([A-Za-z_]\w*)(?![\w(])", code):
                    if name not in local:
                        field(f"{where} `{key}:`", name, attr)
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
    version from an OpenSSH, Exim, ProFTPD, Apache, BIND, PHP or Samba banner must ask `distro_backport()` before reporting."""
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
                    "?/(1(\\\\.[0-9]", "mod_auth_pgsql(_sys)?)/([0-9]", "^9\\\\.([0-9]+)", "PHP/([0-9", "Samba ([0-9")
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
    errors.extend(check_unknown_params(feed_paths() + common_paths()))
    errors.extend(check_unknown_names(feed_paths() + common_paths()))
    errors.extend(check_mock_entrypoint())
    errors.extend(check_conflict_markers())
    errors.extend(check_duplicate_keys(feed_paths() + common_paths() + infra_yaml_paths()))

    if errors:
        print(f"feeds-check: {len(errors)} problem(s):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"feeds-check: {len(hashes)} feeds, lockfile in sync, no duplicate uids, all includes resolve, no literal-field templates, no templates in conditions, categories + descriptions set, no NASL/OpenVAS provenance in feed prose, no flattened stored-result refs, regex builtins called pattern-first, no stridx byte offsets in sub_string, one source per loop, negated matches guarded, http_request steps set tls_insecure on https feeds, no duplicate YAML keys in feeds / inventories / playbooks, no unknown parameter or variable, Python mocks start their server, no merge conflict markers.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
