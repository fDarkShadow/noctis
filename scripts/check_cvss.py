#!/usr/bin/env python3
"""Feed `cvss:` vs NVD: every feed's top-level `cvss:` (and every finding-level `cvss:`
override that names its own `cves:`) must equal a CVSS v3.x base score NVD publishes for
one of those CVEs — NVD's own (Primary) score, or a Secondary one NVD shows (CNA / CISA
ADP) — and `severity:` must be the band of that score. Findings are checked with the
values they really report (their own fields, else the feed's). The project rule: align on
the NVD v3.x score of the CVE the feed proves. With several CVEs the check only knows the
score belongs to *one* of them — which CVE the feed proves is for the author / reviewer.

The check runs offline against `scripts/data/nvd-cvss.json`, a cache of the v3.x base
scores of every CVE the feeds name. CVEs with no v3.x score in NVD (v2-only, v4-only or
unpublished) are cached as empty and never checked. A CVE missing from the cache is
reported as a warning only, so a new feed never fails CI on it; run `--refresh` to fetch
it (NVD records come from the fkie-cad mirror on raw.githubusercontent.com — the NVD API
itself is rate-limited and often unreachable from sandboxes).

    python3 scripts/check_cvss.py                # offline check (CI)
    python3 scripts/check_cvss.py --refresh      # fetch CVEs missing from the cache, then check
    python3 scripts/check_cvss.py --refresh-all  # re-fetch every CVE (NVD rescored), then check

Run via `task feeds-cvss` (from infra/). A deliberate deviation goes in CVSS_EXEMPT with
its reason, and the feed says why in a `#` comment next to `cvss:`.
"""
import glob
import json
import os
import sys
import urllib.error
import urllib.request

import yaml

REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), ".."))
FEEDS_DIR = os.path.join(REPO_ROOT, "tests", "vulnerabilities")
CACHE_PATH = os.path.join(REPO_ROOT, "scripts", "data", "nvd-cvss.json")
MIRROR = "https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main"

CVSS_EXEMPT = {
    # NVD scores CVE-2010-0738 5.3, but the verb-tampering bypass reaches every MBean
    # (MainDeployer.deploy → unauthenticated RCE, CISA KEV): impact-based 9.8, see the feed.
    "jboss/jboss-console-auth-bypass.yaml",
}


def nvd_url(cve: str) -> str:
    year, num = cve.split("-")[1], cve.split("-")[2]
    return f"{MIRROR}/CVE-{year}/CVE-{year}-{num[:-2]}xx/{cve}.json"


def fetch_scores(cve: str) -> dict:
    """{"primary": [...], "secondary": [...]} v3.x base scores; both empty when none."""
    try:
        with urllib.request.urlopen(nvd_url(cve), timeout=30) as r:
            record = json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:  # NVD never published it
            return {"primary": [], "secondary": []}
        raise
    metrics = record.get("metrics", {})
    out = {"primary": set(), "secondary": set()}
    for key in ("cvssMetricV31", "cvssMetricV30"):
        for m in metrics.get(key, []):
            score = m.get("cvssData", {}).get("baseScore")
            if score is not None:
                out["primary" if m.get("type") == "Primary" else "secondary"].add(float(score))
    return {k: sorted(v) for k, v in out.items()}


def load_cache() -> dict:
    if not os.path.isfile(CACHE_PATH):
        return {}
    with open(CACHE_PATH) as f:
        return json.load(f)


def save_cache(cache: dict) -> None:
    os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)
    lines = [f"  {json.dumps(k)}: {json.dumps(v, separators=(',', ':'))}" for k, v in sorted(cache.items())]
    with open(CACHE_PATH, "w") as f:
        f.write("{\n" + ",\n".join(lines) + "\n}\n")


def feeds() -> list[tuple[str, dict]]:
    out = []
    for p in sorted(glob.glob(os.path.join(FEEDS_DIR, "**", "*.yaml"), recursive=True)):
        with open(p) as f:
            doc = yaml.safe_load(f)
        if isinstance(doc, dict):
            out.append((os.path.relpath(p, FEEDS_DIR), doc))
    return out


def findings(doc: dict):
    for step in doc.get("steps") or []:
        if not isinstance(step, dict):
            continue
        for branch in ("on_match", "on_success", "on_failure", "on_no_match"):
            spec = (step.get(branch) or {}).get("finding") if isinstance(step.get(branch), dict) else None
            if isinstance(spec, dict):
                yield step.get("id", "?"), spec


def band(score: float) -> str:
    return "critical" if score >= 9.0 else "high" if score >= 7.0 else "medium" if score >= 4.0 \
        else "low" if score > 0 else "info"


def checks(rel: str, doc: dict):
    """(where, cves, cvss, severity) to verify for one feed: the feed itself, and every
    finding with its *effective* values — a finding inherits the feed's cves / cvss /
    severity for each field it does not set (as src/engine/finding.rs does)."""
    cves, cvss, sev = doc.get("cves") or [], doc.get("cvss"), doc.get("severity")
    if cves and cvss is not None:
        yield "feed", cves, cvss, sev
    for step_id, spec in findings(doc):
        if not any(k in spec for k in ("cves", "cvss", "severity")):
            continue  # same values as the feed, already checked
        f_cves = spec["cves"] if spec.get("cves") is not None else cves  # [] = no CVE
        f_cvss = spec["cvss"] if spec.get("cvss") is not None else cvss
        if f_cves and f_cvss is not None:
            yield f"step {step_id} finding", f_cves, f_cvss, spec.get("severity") or sev


def main() -> int:
    args = sys.argv[1:]
    unknown = [a for a in args if a not in ("--refresh", "--refresh-all")]
    if unknown:
        print(f"unknown argument(s): {' '.join(unknown)}\n{__doc__}", file=sys.stderr)
        return 2
    refresh_all = "--refresh-all" in args
    refresh = refresh_all or "--refresh" in args
    if not refresh and not os.path.isfile(CACHE_PATH):
        print(f"error: {os.path.relpath(CACHE_PATH, REPO_ROOT)} is missing — run check_cvss.py --refresh-all")
        return 1
    cache = load_cache()
    all_feeds = feeds()
    wanted = sorted({c for _, d in all_feeds for _, cves, _, _ in checks("", d) for c in cves})

    if refresh:
        todo = wanted if refresh_all else [c for c in wanted if c not in cache]
        try:
            for i, cve in enumerate(todo, 1):
                cache[cve] = fetch_scores(cve)
                if i % 50 == 0:
                    print(f"  fetched {i}/{len(todo)}", file=sys.stderr)
                    save_cache(cache)
        finally:
            save_cache(cache)  # keep what was fetched even if the network failed mid-way
        print(f"cache: {len(todo)} CVE(s) fetched, {len(cache)} cached")

    errors, missing = [], set()
    for rel, doc in all_feeds:
        for where, cves, cvss, sev in checks(rel, doc):
            known = [c for c in cves if c in cache]
            missing.update(c for c in cves if c not in cache)
            primary = {s for c in known for s in cache[c]["primary"]}
            allowed = primary | {s for c in known for s in cache[c]["secondary"]}
            if not allowed or rel in CVSS_EXEMPT:
                continue  # nothing v3 to align on (v2-only / unpublished), or deliberate
            if float(cvss) not in allowed:
                hint = sorted(primary) or sorted(allowed)
                errors.append(
                    f"{rel}: {where} cvss {cvss} is not an NVD v3.x score of {', '.join(cves)} "
                    f"(NVD: {', '.join(map(str, hint))}) — use the score of the CVE the feed proves"
                )
            elif sev != band(float(cvss)):
                errors.append(f"{rel}: {where} severity {sev} does not match cvss {cvss} "
                              f"(expected {band(float(cvss))})")

    for cve in sorted(missing):
        print(f"warning: {cve} not in {os.path.relpath(CACHE_PATH, REPO_ROOT)} — run check_cvss.py --refresh")
    for e in errors:
        print(f"error: {e}")
    if errors:
        print(f"\n{len(errors)} error(s) — severity bands: critical >= 9.0, high >= 7.0, "
              "medium >= 4.0, low > 0.")
        return 1
    print(f"cvss OK ({len(all_feeds)} feeds, {len(wanted) - len(missing)} CVEs checked)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
