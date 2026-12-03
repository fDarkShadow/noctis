#!/usr/bin/env python3
"""Generate the feed catalogue pages of the GitHub Pages site.

Reads every feed under tests/vulnerabilities/ and writes, under docs/feeds/:

    index.html        the catalogue: one row per product directory
    cves.html         every CVE the feeds cover, with a link to the feed
    <product>.html    one page per product directory, one section per feed

The output is generated, not committed (docs/feeds/ is git-ignored): the Pages
workflow runs this script before Jekyll. Preview locally with `task docs-catalog`.

    python3 scripts/gen_feed_catalog.py            # write docs/feeds/
    python3 scripts/gen_feed_catalog.py --out DIR  # write somewhere else
"""
from __future__ import annotations

import argparse
import collections
import glob
import html
import json
import os
import re
import shutil

import yaml

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
FEEDS_DIR = os.path.join(ROOT, "tests", "vulnerabilities")
REPO = "https://github.com/fDarkShadow/noctis"
SEVERITIES = ["critical", "high", "medium", "low", "info"]

# Display names the feed names can't give (see product_label): the directory
# slug is an abbreviation or the product was renamed.
LABELS = {
    "adobe-aem": "Adobe Experience Manager",
    "alcatel-omnipcx": "Alcatel-Lucent OmniPCX",
    "axis-camera": "Axis network cameras",
    "barracuda-esg": "Barracuda Email Security Gateway",
    "cisco-rv": "Cisco Small Business RV routers",
    "cisco-wsma": "Cisco IOS XE (WSMA)",
    "cslu": "Cisco Smart Licensing Utility",
    "cucm": "Cisco Unified Communications Manager",
    "datum-psm": "Datum Systems PSM",
    "dlink-exportsettings": "D-Link / TOTOLINK (ExportSettings)",
    "general": "Misconfigurations & exposures",
    "gscripts-dns-tools": "GScripts.net DNS Tools",
    "hugegraph": "Apache HugeGraph",
    "ivanti-csa": "Ivanti Cloud Services Appliance",
    "ivanti-ics": "Ivanti Connect Secure",
    "ivanti-vtm": "Ivanti Virtual Traffic Manager",
    "microfocus-obr": "Micro Focus Operations Bridge Reporter",
    "microsoft-httpsys": "Microsoft HTTP.sys",
    "microsoft-ssrs": "Microsoft SQL Server Reporting Services",
    "netgear-readynas": "NETGEAR ReadyNAS",
    "netgear-wnr1000": "NETGEAR WNR1000",
    "oim": "Oracle Identity Manager",
    "oracle-ebs": "Oracle E-Business Suite",
    "oracle-oam": "Oracle Access Manager",
    "polyfill": "polyfill.io CDN",
    "pulse-secure": "Pulse Connect Secure",
    "sap-solman": "SAP Solution Manager",
    "solarwinds-srm": "SolarWinds Storage Resource Monitor",
    "sonicwall-sma": "SonicWall SMA 100",
    "sonicwall-sslvpn": "SonicWall SSL VPN",
    "symantec-sepm": "Symantec Endpoint Protection Manager",
    "tp-link-wr841n": "TP-Link TL-WR841N",
    "vcenter-vsan": "VMware vCenter",
    "wd-mybooklive": "WD My Book Live",
    "wd-mycloud": "WD My Cloud",
    "whd": "SolarWinds Web Help Desk",
}

CATEGORY_LABELS = {
    "exposure": "Exposure",
    "hardening": "Hardening",
    "default-credentials": "Default credentials",
    "auth-bypass": "Auth bypass",
    "rce": "Remote code execution",
    "sqli": "SQL injection",
    "file-read": "File read",
    "xss": "XSS",
    "ssrf": "SSRF",
}


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def product_label(slug: str, names: list[str]) -> str:
    """The product's display name, taken from its feeds' names when a run of
    words there spells the directory slug (`bigip` → `BIG-IP`)."""
    if slug in LABELS:
        return LABELS[slug]
    key, seen = norm(slug), collections.Counter()
    for name in names:
        words = name.split()
        for i in range(len(words)):
            for j in range(i + 1, min(i + 6, len(words)) + 1):
                span = " ".join(words[i:j]).strip("'\"(),:;—/ ")
                if norm(span) == key:
                    seen[span] += 1
    if seen:
        return seen.most_common(1)[0][0]
    return " ".join(w if w.isupper() else w.capitalize() for w in slug.split("-"))


def max_qod(node) -> int | None:
    best = None
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "qod" and isinstance(v, (int, float)):
                best = max(best or 0, int(v))
            else:
                sub = max_qod(v)
                if sub is not None:
                    best = max(best or 0, sub)
    elif isinstance(node, list):
        for v in node:
            sub = max_qod(v)
            if sub is not None:
                best = max(best or 0, sub)
    return best


def actions(steps) -> list[str]:
    out: list[str] = []
    for s in steps or []:
        a = s.get("action") if isinstance(s, dict) else None
        if a and a not in out:
            out.append(a)
    return out


def cve_key(c: str):
    m = re.match(r"CVE-(\d+)-(\d+)", c)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def load():
    products = collections.defaultdict(list)
    for path in sorted(glob.glob(os.path.join(FEEDS_DIR, "*", "*.yaml"))):
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
        slug = os.path.basename(os.path.dirname(path))
        products[slug].append({
            "id": os.path.splitext(os.path.basename(path))[0],
            "path": os.path.relpath(path, ROOT),
            "name": str(doc.get("name", "")).strip(),
            "description": str(doc.get("description") or "").strip(),
            "cves": [str(c) for c in doc.get("cves") or []],
            "cvss": doc.get("cvss"),
            "severity": str(doc.get("severity") or "").lower(),
            "category": doc.get("category"),
            "services": doc.get("services") or [],
            "references": [str(r) for r in doc.get("references") or []],
            "qod": max_qod(doc.get("steps")),
            "actions": actions(doc.get("steps")),
            "credentials": bool(doc.get("requires_credentials")),
        })
    return products


def esc(s) -> str:
    return html.escape(str(s), quote=True)


def front_matter(**kv) -> str:
    # JSON strings are valid YAML scalars, and escape everything that matters.
    lines = ["---", "layout: doc", "catalog: true"]
    lines += [f"{k}: {json.dumps(v, ensure_ascii=False)}" for k, v in kv.items() if v is not None]
    return "\n".join(lines + ["---", "{% raw %}"]) + "\n"


def clip(text: str, n: int = 158) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= n else text[: n - 1].rsplit(" ", 1)[0].rstrip(",;:—-") + "…"


def sev_badge(sev: str) -> str:
    return f'<span class="sev sev-{esc(sev)}">{esc(sev or "n/a")}</span>'


def top_severity(feeds) -> str:
    sevs = [f["severity"] for f in feeds if f["severity"] in SEVERITIES]
    return min(sevs, key=SEVERITIES.index) if sevs else ""


def cve_link(c: str) -> str:
    return f'<a href="https://nvd.nist.gov/vuln/detail/{esc(c)}" rel="nofollow">{esc(c)}</a>'


def product_page(slug: str, label: str, feeds) -> str:
    cves = sorted({c for f in feeds for c in f["cves"]}, key=cve_key, reverse=True)
    n = len(feeds)
    checks = f"{n} vulnerability check{'s' if n > 1 else ''}"
    if slug == "general":
        seo_title = f"Misconfiguration & exposure checks ({n})"
        desc = (f"{n} evidence-based checks for misconfigurations and exposed services: "
                + ", ".join(f["name"] for f in feeds[:4]))
    else:
        # Headline CVE: the first one of the highest-CVSS feed (file order breaks ties).
        lead = next((f["cves"][0] for f in sorted(feeds, key=lambda f: -(f["cvss"] or 0)) if f["cves"]), None)
        more = f" and {len(cves) - 1} more" if len(cves) > 1 else ""
        # Longest first; keep under ~60 chars with the " | noctis" suffix.
        options = [f"{label} vulnerability scanner — {lead}{more}",
                   f"{label} vulnerability scanner — {lead}"] if lead else []
        options += [f"{label} vulnerability scanner", f"{label} vulnerability checks", label]
        seo_title = next((o for o in options if len(o) <= 58), label)
        desc = (f"noctis detects {n} {label} vulnerabilit{'ies' if n > 1 else 'y'}"
                + (f" ({', '.join(cves[:4])}{'…' if len(cves) > 4 else ''})" if cves else "")
                + " with open-source YAML checks that prove the bug on the live service.")
    out = [front_matter(
        title=seo_title,
        nav_title=label,
        description=clip(desc),
        permalink=f"/feeds/{slug}.html",
        source_path=f"tests/vulnerabilities/{slug}",
    )]
    out.append(f"<h1>{esc(label)} — {checks}</h1>\n")
    if slug == "general":
        out.append("<p>Checks that are not tied to one product: exposed services, weak protocol "
                   "configuration and features open to abuse. Each one runs on every matching "
                   "service noctis is given.</p>\n")
    else:
        out.append(f"<p>noctis ships {checks} for {esc(label)}"
                   + (f", covering {len(cves)} CVE{'s' if len(cves) > 1 else ''}" if cves else "")
                   + ". Each check is a YAML feed that has to <strong>observe</strong> the "
                   "vulnerable behaviour on the live service before it reports a finding — no "
                   "version-banner guessing — and grades the finding with a QoD score.</p>\n")
    out.append(f'<p><a href="index.html">← All products</a> · '
               f'<a href="{REPO}/tree/main/tests/vulnerabilities/{esc(slug)}">Feeds on GitHub</a></p>\n')
    for f in sorted(feeds, key=lambda f: (SEVERITIES.index(f["severity"]) if f["severity"] in SEVERITIES else 9, f["name"])):
        out.append(f'\n<h2 id="{esc(f["id"])}">{esc(f["name"])}</h2>\n')
        out.append('<table class="feed-meta"><tbody>\n')
        if f["cves"]:
            out.append(f'<tr><th>CVE</th><td>{", ".join(cve_link(c) for c in f["cves"])}</td></tr>\n')
        sev = sev_badge(f["severity"]) + (f' · CVSS {esc(f["cvss"])}' if f["cvss"] is not None else "")
        out.append(f"<tr><th>Severity</th><td>{sev}</td></tr>\n")
        if f["category"]:
            out.append(f'<tr><th>Category</th><td><code>{esc(f["category"])}</code> — '
                       f'{esc(CATEGORY_LABELS.get(f["category"], f["category"]))}</td></tr>\n')
        if f["services"]:
            out.append(f'<tr><th>Services</th><td>{", ".join("<code>" + esc(s) + "</code>" for s in f["services"])}</td></tr>\n')
        how = ", ".join("<code>" + esc(a) + "</code>" for a in f["actions"])
        if f["qod"]:
            how += f" · highest QoD {f['qod']}"
        if f["credentials"]:
            how += " · needs scan credentials"
        out.append(f"<tr><th>Detection</th><td>{how}</td></tr>\n")
        out.append(f'<tr><th>Feed</th><td><a href="{REPO}/blob/main/{esc(f["path"])}"><code>{esc(f["path"])}</code></a></td></tr>\n')
        out.append("</tbody></table>\n")
        if f["description"]:
            paras = [p.strip() for p in re.split(r"\n\s*\n", f["description"]) if p.strip()]
            out += ["<p>" + esc(" ".join(p.split())) + "</p>\n" for p in paras]
        if f["references"]:
            out.append("<p>References:</p>\n<ul>\n")
            out += [f'<li><a href="{esc(r)}" rel="nofollow">{esc(r)}</a></li>\n'
                    for r in f["references"] if r.startswith(("http://", "https://"))]
            out.append("</ul>\n")
    out.append("{% endraw %}\n")
    return "".join(out)


def index_page(rows, n_feeds, n_cves, cat_counts) -> str:
    out = [front_matter(
        title=f"Vulnerability check catalog — {n_feeds} tests, {n_cves} CVEs",
        nav_title="Feed catalog",
        description=clip(f"Browse the {n_feeds} open-source YAML vulnerability checks bundled with "
                         f"noctis: {n_cves} CVEs across {len(rows)} products, plus misconfiguration "
                         "and exposure checks."),
        nav_order=4.5,
        permalink="/feeds/",
        source_path="tests/vulnerabilities",
    )]
    out.append("<h1>Feed catalog</h1>\n")
    out.append(f"<p>Every check noctis runs is a YAML feed in "
               f'<a href="{REPO}/tree/main/tests/vulnerabilities"><code>tests/vulnerabilities/</code></a>. '
               f"This catalog lists the <strong>{n_feeds} vulnerability tests</strong> bundled in the "
               f"current release — <strong>{n_cves} distinct CVEs</strong> across {len(rows)} products. "
               f'Looking for one CVE? See the <a href="cves.html">CVE index</a>.</p>\n')
    out.append("<h2>By category</h2>\n<ul>\n")
    for cat, n in cat_counts:
        out.append(f"<li><code>{esc(cat)}</code> — {esc(CATEGORY_LABELS.get(cat, cat))}: {n}</li>\n")
    out.append("</ul>\n<h2>By product</h2>\n")
    out.append('<p><label for="catalog-filter" class="sr-only">Filter products</label>'
               '<input id="catalog-filter" type="search" placeholder="Filter products or CVEs…" '
               'autocomplete="off"></p>\n')
    out.append('<table id="catalog"><thead><tr><th>Product</th><th>Checks</th><th>CVEs</th>'
               "<th>Top severity</th></tr></thead><tbody>\n")
    for slug, label, n, cves, sev in rows:
        out.append(f'<tr data-k="{esc((label + " " + slug + " " + " ".join(cves)).lower())}">'
                   f'<td><a href="{esc(slug)}.html">{esc(label)}</a></td><td>{n}</td>'
                   f"<td>{len(cves)}</td><td>{sev_badge(sev)}</td></tr>\n")
    out.append("</tbody></table>\n")
    out.append("<script>(function(){var i=document.getElementById('catalog-filter'),"
               "r=document.querySelectorAll('#catalog tbody tr');i.addEventListener('input',function(){"
               "var q=i.value.trim().toLowerCase();r.forEach(function(t){"
               "t.hidden=q&&t.getAttribute('data-k').indexOf(q)<0;});});})();</script>\n")
    out.append("{% endraw %}\n")
    return "".join(out)


def cves_page(entries, n_cves) -> str:
    out = [front_matter(
        title=f"CVE detection index — {n_cves} CVEs",
        nav_title="CVE index",
        description=clip(f"Every CVE the noctis vulnerability scanner detects — {n_cves} CVEs, each "
                         "with the open-source YAML check that proves it on a live service."),
        permalink="/feeds/cves.html",
        source_path="tests/vulnerabilities",
    )]
    out.append(f"<h1>CVE index — {n_cves} CVEs</h1>\n")
    out.append('<p>Each CVE links to the noctis check that detects it. '
               '<a href="index.html">← Browse by product</a></p>\n')
    out.append('<table class="cve-index"><thead><tr><th>CVE</th><th>Check</th><th>Severity</th>'
               "</tr></thead><tbody>\n")
    for c, slug, label, f in entries:
        out.append(f'<tr id="{esc(c)}"><td>{cve_link(c)}</td>'
                   f'<td><a href="{esc(slug)}.html#{esc(f["id"])}">{esc(label)}: {esc(f["name"])}</a></td>'
                   f'<td>{sev_badge(f["severity"])}</td></tr>\n')
    out.append("</tbody></table>\n{% endraw %}\n")
    return "".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "feeds"))
    args = ap.parse_args()

    products = load()
    labels = {s: product_label(s, [f["name"] for f in fs]) for s, fs in products.items()}

    shutil.rmtree(args.out, ignore_errors=True)
    os.makedirs(args.out)

    rows, entries, cats = [], [], collections.Counter()
    for slug, feeds in products.items():
        with open(os.path.join(args.out, f"{slug}.html"), "w", encoding="utf-8") as fh:
            fh.write(product_page(slug, labels[slug], feeds))
        cves = sorted({c for f in feeds for c in f["cves"]}, key=cve_key, reverse=True)
        rows.append((slug, labels[slug], len(feeds), cves, top_severity(feeds)))
        for f in feeds:
            cats[f["category"] or "uncategorised"] += 1
            entries += [(c, slug, labels[slug], f) for c in f["cves"]]

    rows.sort(key=lambda r: r[1].lower())
    # One row per CVE: a CVE checked by several feeds keeps the first by severity.
    seen, uniq = set(), []
    rank = lambda sev: SEVERITIES.index(sev) if sev in SEVERITIES else len(SEVERITIES)
    entries.sort(key=lambda e: rank(e[3]["severity"]))
    entries.sort(key=lambda e: cve_key(e[0]), reverse=True)  # stable: severity order kept per CVE
    for e in entries:
        if e[0] not in seen:
            seen.add(e[0])
            uniq.append(e)
    n_feeds = sum(r[2] for r in rows)
    cat_counts = sorted(((c, n) for c, n in cats.items() if c != "uncategorised"), key=lambda x: -x[1])

    with open(os.path.join(args.out, "index.html"), "w", encoding="utf-8") as fh:
        fh.write(index_page(rows, n_feeds, len(seen), cat_counts))
    with open(os.path.join(args.out, "cves.html"), "w", encoding="utf-8") as fh:
        fh.write(cves_page(uniq, len(seen)))
    print(f"feed catalog: {len(rows)} product pages, {n_feeds} feeds, {len(seen)} CVEs → "
          f"{os.path.relpath(args.out, ROOT)}/")


if __name__ == "__main__":
    main()
