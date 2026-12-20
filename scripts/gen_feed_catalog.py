#!/usr/bin/env python3
"""Generate the feed catalogue pages of the GitHub Pages site.

Reads every feed under tests/vulnerabilities/ and writes, under docs/feeds/:

    products.json     product names / CVEs / check names for the header search
    index.html        the catalogue: one row per product, searchable by product,
                      check name and CVE ID, filterable by category and severity
    <product>.html    one page per product directory, one section per feed,
                      highest CVSS first
    cve/<CVE-ID>.html one page per CVE ID (its own URL, indexable)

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
import subprocess

import yaml

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
FEEDS_DIR = os.path.join(ROOT, "tests", "vulnerabilities")
REPO = "https://github.com/fDarkShadow/noctis"
SITE = "https://noctis-scanner.dev"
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
    # Vendor-qualified names: what people search for ("apache struts scanner").
    "activemq": "Apache ActiveMQ",
    "airflow": "Apache Airflow",
    "apisix": "Apache APISIX",
    "axis2": "Apache Axis2",
    "bigip": "F5 BIG-IP",
    "bluekeep": "Microsoft RDP (BlueKeep)",
    "confluence": "Atlassian Confluence",
    "couchdb": "Apache CouchDB",
    "exchange": "Microsoft Exchange",
    "jira": "Atlassian Jira",
    "jetty": "Eclipse Jetty",
    "log4shell": "Apache Log4j (Log4Shell)",
    "ofbiz": "Apache OFBiz",
    "rails": "Ruby on Rails",
    "regresshion": "OpenSSH (regreSSHion)",
    "shellshock": "GNU Bash (Shellshock)",
    "spring4shell": "Spring Framework (Spring4Shell)",
    "struts": "Apache Struts",
    "superset": "Apache Superset",
    "tapestry": "Apache Tapestry",
    "tomcat": "Apache Tomcat",
    "weblogic": "Oracle WebLogic",
    "websphere": "IBM WebSphere",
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
            "ports": [int(p) for p in doc.get("ports") or []],
            "references": [str(r) for r in doc.get("references") or []],
            "qod": max_qod(doc.get("steps")),
            "actions": actions(doc.get("steps")),
            "credentials": bool(doc.get("requires_credentials")),
            "steps": doc.get("steps") or [],
            "source": open(path, encoding="utf-8").read(),
        })
    return products


# "CVE-2017-3184 — " prefix, " (CVSS 10.0)" suffix, and a trailing "(CVE-…, CVE-…)"
# made only of CVE IDs: the feed's table already shows them right under the heading.
_CVE_PREFIX = re.compile(r"^CVE-\d{4}-\d+\s+—\s+")
_CVSS_SUFFIX = re.compile(r"\s*\(CVSS [0-9.]+\)$")
_CVE_ONLY_SUFFIX = re.compile(r"\s*\((?:CVE-\d{4}-\d+(?:\s*[,/]\s*|\s+and\s+)?)+\)$")


def display_name(name: str) -> str:
    out = _CVE_ONLY_SUFFIX.sub("", _CVSS_SUFFIX.sub("", _CVE_PREFIX.sub("", name)))
    return out or name


def esc(s) -> str:
    return html.escape(str(s), quote=True)


def front_matter(**kv) -> str:
    # JSON strings are valid YAML scalars, and escape everything that matters.
    lines = ["---", "layout: doc", "catalog: true"]
    lines += [f"{k}: {json.dumps(v, ensure_ascii=False)}" for k, v in kv.items() if v is not None]
    return "\n".join(lines + ["---", "{% raw %}"]) + "\n"


def last_modified() -> dict:
    """Product slug -> ISO date of the last commit that touched one of its feeds, for
    the sitemap's <lastmod>. Empty without git or in a shallow clone, where every
    file would carry the date of the one commit fetched."""
    def git(*args):
        return subprocess.run(["git", "-C", ROOT, *args], capture_output=True, text=True, check=True).stdout
    try:
        if git("rev-parse", "--is-shallow-repository").strip() != "false":
            return {}
        log = git("log", "--format=@%cI", "--name-only", "--", "tests/vulnerabilities")
    except (OSError, subprocess.CalledProcessError):
        return {}
    dates, when = {}, None
    for line in log.splitlines():
        if line.startswith("@"):
            when = line[1:]
        elif line.startswith("tests/vulnerabilities/") and line.count("/") >= 3:
            dates.setdefault(line.split("/")[2], when)   # log is newest first
    return dates


def clip(text: str, n: int = 158) -> str:
    """Meta-description text: plain, at most n chars, cut at a sentence end when one
    lands late enough, else at a word."""
    text = re.sub(r"\s+", " ", meta_safe(text)).strip()
    if len(text) <= n:
        return text
    end = max(text.rfind(". ", 0, n), text.rfind(".) ", 0, n - 1))
    if end >= 90:
        return text[: end + 1 + (text[end + 1] == ")")].rstrip()
    return text[: n - 1].rsplit(" ", 1)[0].rstrip(",;:—-") + "…"


def meta_safe(text: str) -> str:
    """jekyll-seo-tag runs strip_html on the description, which eats everything from a
    `<` to the next `>`: write tags as bare words and comparisons as words."""
    text = re.sub(r"</?([A-Za-z][\w-]*)[^<>]*>", r"\1", text)
    text = text.replace("<=", "up to").replace(">=", "from")
    return re.sub(r"<\s*(?=v?\d)", "before ", text).replace("<", "‹").replace(">", "›")


def sev_badge(sev: str) -> str:
    return f'<span class="sev sev-{esc(sev)}">{esc(sev or "n/a")}</span>'


def top_severity(feeds) -> str:
    sevs = [f["severity"] for f in feeds if f["severity"] in SEVERITIES]
    return min(sevs, key=SEVERITIES.index) if sevs else ""


def cve_link(c: str, prefix: str = "cve/") -> str:
    """Link to the CVE's own catalog page (feeds/cve/<id>.html)."""
    return f'<a href="{prefix}{esc(c)}.html">{esc(c)}</a>'


def nvd_link(c: str) -> str:
    return f'<a href="https://nvd.nist.gov/vuln/detail/{esc(c)}" rel="nofollow noopener">{esc(c)} on NVD</a>'


def feed_sort_key(f: dict):
    """Highest CVSS first (feeds without a score last), then severity, then name."""
    cvss = f["cvss"] if isinstance(f["cvss"], (int, float)) else -1
    sev = SEVERITIES.index(f["severity"]) if f["severity"] in SEVERITIES else 9
    return (-cvss, sev, f["name"])


SKIP_ACTIONS = {"set_var", "sleep", "tcp_close"}
TEMPLATE = re.compile(r"\{\{\s*([^}]+?)\s*\}\}")


def short(text, n: int = 90) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[: n - 1] + "…"


def code(text, n: int = 90) -> str:
    return "<code>" + esc(short(text, n)) + "</code>"


def readable(text: str) -> str:
    """An evidence template as prose: `{{var.field}}` placeholders become `…`."""
    return " ".join(TEMPLATE.sub("…", str(text)).split())


def step_line(st: dict) -> str | None:
    """One human-readable line for a feed step, or None for plumbing steps."""
    a = st.get("action")
    if a in SKIP_ACTIONS or not a:
        return None
    if a == "http_request":
        req = f"{st.get('method', 'GET')} {st.get('path', '/')}"
        line = f"HTTP(S) request {code(req)}"
        if st.get("body"):
            line += " with a crafted body"
    elif a == "tcp_connect":
        if st.get("send_hex"):
            line = "Raw TCP: sends a binary frame"
        elif st.get("send"):
            first = str(st["send"]).replace("\\r", "").split("\n")[0].split("\r")[0]
            line = f"Raw TCP (TLS on HTTPS), sent verbatim: {code(first)}"
        else:
            line = "TCP connect and banner grab"
    elif a == "tcp_dialogue":
        if st.get("send_hex"):
            line = "TCP dialogue: one binary protocol frame"
        else:
            cmds = [str(c) for c in st.get("commands") or []]
            line = "TCP dialogue" + (": " + ", ".join(code(c, 40) for c in cmds[:4]) if cmds else "")
            if len(cmds) > 4:
                line += f" (+{len(cmds) - 4} more)"
    elif a == "tcp_open":
        line = "Opens a persistent TCP/TLS socket"
    elif a == "tcp_send":
        line = "Sends a binary frame on the open socket" if st.get("send_hex") else \
            f"Sends {code(str(st.get('send', '')).splitlines()[0] if st.get('send') else '…')} on the open socket"
    elif a == "tcp_starttls":
        line = "Upgrades the open socket to TLS (STARTTLS)"
    elif a == "udp_probe":
        line = "UDP datagram probe"
    elif a == "tls_check":
        line = "TLS handshake: protocol version, cipher and certificate inspection"
    elif a == "ssh_check":
        line = "SSH banner and authentication-method probe"
    elif a == "ssh_exec":
        line = "SSH login" + (f" and command {code(st['command'], 50)}" if st.get("command") else "")
    elif a == "snmp_get":
        line = "SNMP v2c GET" + (" trying several community strings" if st.get("communities") else "")
    elif a == "tcp_syn":
        line = "Raw SYN half-open port probe"
    elif a == "tcp_syn_ttl":
        line = "TTL-limited SYN sweep collecting ICMP time-exceeded replies"
    elif a == "wait_oob":
        line = "Waits for an out-of-band callback from the target (blind confirmation)"
    elif a == "script":
        line = "Parses / computes the next value with a Rhai script"
    elif a == "match":
        pat = str(st.get("pattern", ""))
        if pat in ("", "^", "(?s)^", ".*", "(?s).*", "(?s).") and st.get("condition"):
            line = f"Checks {code(st['condition'], 80)}"
        else:
            line = (f'Checks <code>{esc(st.get("source", "?"))}</code> '
                    f'{"does not match" if st.get("negate") else "for"} {code(pat, 70)}')
    else:
        line = esc(a)
    if st.get("loop"):
        over = (st["loop"] or {}).get("over") if isinstance(st["loop"], dict) else None
        if isinstance(over, list):
            line += f", for each of {len(over)} values"
    for branch in ("on_match", "on_success"):
        f = (st.get(branch) or {}).get("finding") if isinstance(st.get(branch), dict) else None
        if isinstance(f, dict):
            ev = readable(f.get("title") or f.get("evidence") or "")
            q = f.get("qod")
            line += (' → <span class="fnd">finding' + (f" QoD {esc(q)}" if q is not None else "") + "</span>"
                     + (f": {esc(short(ev, 140))}" if ev else ""))
            break
    return line


def steps_html(feed: dict, limit: int = 14) -> str:
    lines = [ln for ln in (step_line(st) for st in feed["steps"] if isinstance(st, dict)) if ln]
    if not lines:
        return ""
    out = ['<p class="how-title">How noctis detects it</p>\n<ol class="how">\n']
    out += [f"<li>{ln}</li>\n" for ln in lines[:limit]]
    if len(lines) > limit:
        out.append(f'<li class="more">… and {len(lines) - limit} more steps — see the feed source below</li>\n')
    out.append("</ol>\n")
    return "".join(out)


# A product with more feeds than this does not embed each feed's YAML source (the
# `Feed` row links to it on GitHub): mysql alone would be a 7 MB page.
PRODUCT_SOURCE_LIMIT = 150


def breadcrumb(slug: str, label: str) -> str:
    items = [("Home", f"{SITE}/"), ("Feed catalog", f"{SITE}/feeds/"), (label, f"{SITE}/feeds/{slug}.html")]
    ld = {"@context": "https://schema.org", "@type": "BreadcrumbList", "itemListElement": [
        {"@type": "ListItem", "position": i + 1, "name": n, "item": u} for i, (n, u) in enumerate(items)]}
    return ('<nav class="crumbs" aria-label="Breadcrumb"><a href="../">Home</a> › '
            f'<a href="./">Feed catalog</a> › <span aria-current="page">{esc(label)}</span></nav>\n'
            f'<script type="application/ld+json">{json.dumps(ld, ensure_ascii=False)}</script>\n')




def product_page(slug: str, label: str, feeds, modified=None) -> str:
    cves = sorted({c for f in feeds for c in f["cves"]}, key=cve_key, reverse=True)
    n = len(feeds)
    checks = f"{n} vulnerability check{'s' if n > 1 else ''}"
    if slug == "general":
        seo_title = f"Misconfiguration & exposure checks ({n})"
        desc = (f"{n} evidence-based checks for misconfigurations and exposed services: "
                + ", ".join(display_name(f["name"]) for f in feeds[:4]))
    else:
        # Headline CVE: the first one of the highest-CVSS feed (file order breaks ties).
        lead = next((f["cves"][0] for f in sorted(feeds, key=lambda f: -(f["cvss"] or 0)) if f["cves"]), None)
        more = f" and {len(cves) - 1} more" if len(cves) > 1 else ""
        # Longest first; at most 65 chars with the " | noctis" suffix.
        options = [f"{label} vulnerability scanner — {lead}{more}",
                   f"{label} vulnerability scanner — {lead}"] if lead else []
        options += [f"{label} vulnerability scanner", f"{label} vulnerability checks", label]
        seo_title = next((o for o in options if len(o) <= 56), label)
        only = feeds[0]["description"] if n == 1 else ""
        # The lead CVE prefixes the description unless the description names it already.
        cve_tag = f" {lead}" if lead and lead not in only else ""
        desc = (f"{label}{cve_tag}: {only}" if only else
                f"noctis detects {n} {label} vulnerabilit{'ies' if n > 1 else 'y'}"
                + (f" ({', '.join(cves[:4])}{'…' if len(cves) > 4 else ''})" if cves else "")
                + " with open-source YAML checks that prove the bug on the live service.")
    out = [front_matter(
        title=seo_title,
        nav_title=label,
        description=clip(desc),
        permalink=f"/feeds/{slug}.html",
        source_path=f"tests/vulnerabilities/{slug}",
        last_modified_at=modified,
    )]
    out.append(breadcrumb(slug, label))
    out.append(f"<h1>{esc(label)} — {checks}</h1>\n")
    if slug == "general":
        out.append("<p>Checks that are not tied to one product: exposed services, weak protocol "
                   "configuration and features open to abuse. Each one runs on every matching "
                   "service noctis is given.</p>\n")
    else:
        out.append(f"<p>noctis ships {checks} for {esc(label)}"
                   + (f", covering {len(cves)} CVE{'s' if len(cves) > 1 else ''}" if cves else "")
                   + ", listed from the highest CVSS score down; each one reports a finding only after it <strong>observed</strong> "
                   "the bug on the live service or read the version the service announces.</p>\n")
    out.append(f'<p><a href="./">← All products</a> · '
               f'<a href="{REPO}/tree/main/tests/vulnerabilities/{esc(slug)}">Feeds on GitHub</a></p>\n')
    shown = collections.Counter(display_name(f["name"]) for f in feeds)
    for f in sorted(feeds, key=feed_sort_key):
        heading = display_name(f["name"])
        if shown[heading] > 1:  # two feeds that differ only by their CVE suffix: keep it
            heading = _CVSS_SUFFIX.sub("", _CVE_PREFIX.sub("", f["name"]))
        out.append(f'\n<h2 id="{esc(f["id"])}">{esc(heading)}</h2>\n')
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
        if f["ports"] and f["services"]:
            out.append(f'<tr><th>Ports</th><td>{", ".join("<code>" + str(p) + "</code>" for p in f["ports"])}</td></tr>\n')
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
        out.append(steps_html(f))
        if f["references"]:
            out.append("<p>References:</p>\n<ul>\n")
            out += [f'<li><a href="{esc(r)}" rel="nofollow">{esc(r)}</a></li>\n'
                    for r in f["references"] if r.startswith(("http://", "https://"))]
            out.append("</ul>\n")
        if n <= PRODUCT_SOURCE_LIMIT:
            out.append(f'<details class="feed-src"><summary>Feed source — <code>{esc(f["path"])}</code></summary>'
                       f'<pre><code class="language-yaml">{esc(f["source"].rstrip())}</code></pre></details>\n')
    out.append("{% endraw %}\n")
    return "".join(out)


def cve_page(cve: str, entries, modified=None) -> str:
    """One page per CVE ID: what noctis sends for it and what confirms the finding.
    `entries` = [(slug, label, feed)] of every feed that tracks the CVE."""
    entries = sorted(entries, key=lambda e: feed_sort_key(e[2]))
    slug, label, lead = entries[0]
    seo_title = next(t for t in (f"{cve} detection — {label}", f"{cve} — {label}", cve) if len(t) <= 56)
    desc = f"{cve} ({label}): " + (lead["description"] or display_name(lead["name"]))
    out = [front_matter(
        title=seo_title,
        nav_title=cve,
        description=clip(desc),
        permalink=f"/feeds/cve/{cve}.html",
        source_path=lead["path"],
        last_modified_at=modified,
    )]
    items = [("Home", f"{SITE}/"), ("Feed catalog", f"{SITE}/feeds/"), (label, f"{SITE}/feeds/{slug}.html"),
             (cve, f"{SITE}/feeds/cve/{cve}.html")]
    ld = {"@context": "https://schema.org", "@type": "BreadcrumbList", "itemListElement": [
        {"@type": "ListItem", "position": i + 1, "name": n, "item": u} for i, (n, u) in enumerate(items)]}
    out.append('<nav class="crumbs" aria-label="Breadcrumb"><a href="../../">Home</a> › '
               f'<a href="../">Feed catalog</a> › <a href="../{esc(slug)}.html">{esc(label)}</a> › '
               f'<span aria-current="page">{esc(cve)}</span></nav>\n'
               f'<script type="application/ld+json">{json.dumps(ld, ensure_ascii=False)}</script>\n')
    out.append(f"<h1>{esc(cve)} — {esc(display_name(lead['name']))}</h1>\n")
    out.append(f"<p>noctis detects {esc(cve)} on {esc(label)} with an open-source YAML check that "
               f"<strong>observes</strong> the bug on the live service, or reads the version it announces, before it reports a finding. "
               f'<a href="../{esc(slug)}.html">All {esc(label)} checks →</a> · {nvd_link(cve)}</p>\n')
    for slug, label, f in entries:
        heading = display_name(f["name"])
        out.append(f'\n<h2 id="{esc(f["id"])}">{esc(heading)}</h2>\n<table class="feed-meta"><tbody>\n')
        others = [c for c in f["cves"] if c != cve]
        if others:
            out.append(f'<tr><th>Also tracked as</th><td>{", ".join(cve_link(c, "") for c in others)}</td></tr>\n')
        sev = sev_badge(f["severity"]) + (f' · CVSS {esc(f["cvss"])}' if f["cvss"] is not None else "")
        out.append(f"<tr><th>Severity</th><td>{sev}</td></tr>\n")
        out.append(f'<tr><th>Product</th><td><a href="../{esc(slug)}.html">{esc(label)}</a></td></tr>\n')
        if f["category"]:
            out.append(f'<tr><th>Category</th><td><code>{esc(f["category"])}</code> — '
                       f'{esc(CATEGORY_LABELS.get(f["category"], f["category"]))}</td></tr>\n')
        if f["services"]:
            out.append(f'<tr><th>Services</th><td>{", ".join("<code>" + esc(x) + "</code>" for x in f["services"])}</td></tr>\n')
        how = ", ".join("<code>" + esc(a) + "</code>" for a in f["actions"])
        if f["qod"]:
            how += f" · highest QoD {f['qod']}"
        if f["credentials"]:
            how += " · needs scan credentials"
        out.append(f"<tr><th>Detection</th><td>{how}</td></tr>\n")
        out.append(f'<tr><th>Feed</th><td><a href="{REPO}/blob/main/{esc(f["path"])}"><code>{esc(f["path"])}</code></a></td></tr>\n')
        out.append("</tbody></table>\n")
        for para in [p.strip() for p in re.split(r"\n\s*\n", f["description"]) if p.strip()]:
            out.append("<p>" + esc(" ".join(para.split())) + "</p>\n")
        out.append(steps_html(f))
        refs = [r for r in f["references"] if r.startswith(("http://", "https://"))]
        if refs:
            out.append("<p>References:</p>\n<ul>\n" + "".join(
                f'<li><a href="{esc(r)}" rel="nofollow noopener">{esc(r)}</a></li>\n' for r in refs) + "</ul>\n")
    out.append("{% endraw %}\n")
    return "".join(out)


def index_page(rows, n_feeds, n_cves, cat_counts, sev_counts, modified=None) -> str:
    """The catalog: one row per product, filterable by text (product, check name,
    CVE ID), category and severity. Works without JavaScript as a plain table."""
    out = [front_matter(
        title=f"Vulnerability check catalog — {n_feeds} tests, {n_cves} CVEs",
        nav_title="Feed catalog",
        description=clip(f"Search the {n_feeds} open-source YAML vulnerability checks bundled with "
                         f"noctis by product, CVE ID, category or severity: {n_cves} CVEs across "
                         f"{len(rows)} products."),
        nav_order=4.5,
        permalink="/feeds/",
        source_path="tests/vulnerabilities",
        last_modified_at=modified,
        wide=True,
    )]
    out.append("<h1>Feed catalog</h1>\n")
    out.append(f"<p>Every check noctis runs is a YAML feed in "
               f'<a href="{REPO}/tree/main/tests/vulnerabilities"><code>tests/vulnerabilities/</code></a>. '
               f"The current release bundles <strong>{n_feeds} vulnerability tests</strong> covering "
               f"<strong>{n_cves} distinct CVEs</strong> across {len(rows)} products. Search by product, "
               f"check name or CVE ID, or narrow by category and severity.</p>\n")

    out.append('<div class="catalog-controls">\n')
    out.append('<label for="catalog-filter" class="sr-only">Search the catalog</label>'
               '<input id="catalog-filter" type="search" placeholder="Product, check or CVE — e.g. '
               'confluence, CVE-2021-44228, path traversal" autocomplete="off" spellcheck="false">\n')
    out.append('<div class="chips-row" role="group" aria-label="Category">'
               '<span class="chips-row-label">Category</span>')
    for cat, n in cat_counts:
        out.append(f'<button type="button" class="fchip" data-cat="{esc(cat)}" aria-pressed="false" '
                   f'title="{esc(CATEGORY_LABELS.get(cat, cat))}">{esc(CATEGORY_LABELS.get(cat, cat))}'
                   f" <span>{n}</span></button>")
    out.append("</div>\n")
    out.append('<div class="chips-row" role="group" aria-label="Severity">'
               '<span class="chips-row-label">Severity</span>')
    for sev, n in sev_counts:
        out.append(f'<button type="button" class="fchip fchip-sev sev-{esc(sev)}" data-sev="{esc(sev)}" '
                   f'aria-pressed="false">{esc(sev)} <span>{n}</span></button>')
    out.append("</div>\n")
    out.append('<p id="catalog-count" class="catalog-count" aria-live="polite">'
               f"{len(rows)} products · {n_feeds} checks · {n_cves} CVEs</p>\n")
    out.append("</div>\n")

    out.append('<table id="catalog" class="catalog"><thead><tr>'
               '<th data-sort="name" aria-sort="ascending"><button type="button">Product</button></th>'
               '<th data-sort="checks" class="num"><button type="button">Checks</button></th>'
               '<th>CVEs</th><th>Categories</th>'
               '<th data-sort="sev"><button type="button">Severity</button></th>'
               "</tr></thead><tbody>\n")
    for r in rows:
        slug, label, feeds, cves, sev = r["slug"], r["label"], r["feeds"], r["cves"], r["sev"]
        names = " ".join(f["name"] for f in feeds)
        cats = sorted({f["category"] for f in feeds if f["category"]})
        sevs = sorted({f["severity"] for f in feeds if f["severity"]})
        key = " ".join([label, slug, names, " ".join(cves), " ".join(cats)]).lower()
        shown, rest = cves[:3], cves[3:]
        cve_html = " ".join(f'<a class="cve" href="cve/{esc(c)}.html" data-cve="{esc(c.lower())}">{esc(c)}</a>' for c in shown)
        if rest:
            cve_html += (f' <details class="more"><summary>+{len(rest)}</summary>'
                         + " ".join(f'<a class="cve" href="cve/{esc(c)}.html" data-cve="{esc(c.lower())}">{esc(c)}</a>' for c in rest)
                         + "</details>")
        out.append(
            f'<tr data-k="{esc(key)}" data-cats="{esc(" ".join(cats))}" data-sevs="{esc(" ".join(sevs))}" '
            f'data-name="{esc(label.lower())}" data-checks="{len(feeds)}" data-ncves="{len(cves)}" '
            f'data-sev="{SEVERITIES.index(sev) if sev in SEVERITIES else 9}">'
            f'<td><a href="{esc(slug)}.html">{esc(label)}</a></td>'
            f'<td class="num">{len(feeds)}</td>'
            f'<td class="cves">{cve_html or "<span class=dim>—</span>"}</td>'
            f'<td class="cats">{" ".join("<code>" + esc(c) + "</code>" for c in cats) or "<span class=dim>—</span>"}</td>'
            f"<td>{sev_badge(sev)}</td></tr>\n")
    out.append("</tbody></table>\n")
    out.append('<p id="catalog-empty" class="catalog-empty" hidden>No check matches. '
               f'<a href="{REPO}/issues/new?template=vulnerability.yml">Request one on GitHub</a>.</p>\n')
    out.append('<script src="../assets/js/catalog.js" defer></script>\n')
    out.append("{% endraw %}\n")
    return "".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "feeds"))
    args = ap.parse_args()

    products = load()
    labels = {s: product_label(s, [f["name"] for f in fs]) for s, fs in products.items()}

    modified = last_modified()

    shutil.rmtree(args.out, ignore_errors=True)
    os.makedirs(args.out)

    by_cve = collections.defaultdict(list)
    rows, cves_all, cats, sevs = [], set(), collections.Counter(), collections.Counter()
    for slug, feeds in products.items():
        with open(os.path.join(args.out, f"{slug}.html"), "w", encoding="utf-8") as fh:
            fh.write(product_page(slug, labels[slug], feeds, modified.get(slug)))
        cves = sorted({c for f in feeds for c in f["cves"]}, key=cve_key, reverse=True)
        for f in feeds:
            for c in f["cves"]:
                by_cve[c].append((slug, labels[slug], f))
        rows.append({"slug": slug, "label": labels[slug], "feeds": feeds, "cves": cves,
                     "sev": top_severity(feeds)})
        cves_all.update(cves)
        for f in feeds:
            if f["category"]:
                cats[f["category"]] += 1
            if f["severity"] in SEVERITIES:
                sevs[f["severity"]] += 1

    os.makedirs(os.path.join(args.out, "cve"))
    for cve, entries in by_cve.items():
        with open(os.path.join(args.out, "cve", f"{cve}.html"), "w", encoding="utf-8") as fh:
            fh.write(cve_page(cve, entries, modified.get(entries[0][0])))

    rows.sort(key=lambda r: r["label"].lower())
    n_feeds = sum(len(r["feeds"]) for r in rows)
    cat_counts = sorted(cats.items(), key=lambda x: -x[1])
    sev_counts = [(s, sevs[s]) for s in SEVERITIES if sevs[s]]

    # Header search (docs/assets/js/site.js) loads this on first use to offer product pages.
    products_json = [{"s": r["slug"], "n": r["label"], "c": len(r["feeds"]), "v": r["cves"][:2],
                      "k": " ".join([r["label"], r["slug"], *r["cves"], *(f["name"] for f in r["feeds"])]).lower()}
                     for r in rows]
    with open(os.path.join(args.out, "products.json"), "w", encoding="utf-8") as fh:
        json.dump(products_json, fh, ensure_ascii=False, separators=(",", ":"))
    with open(os.path.join(args.out, "index.html"), "w", encoding="utf-8") as fh:
        fh.write(index_page(rows, n_feeds, len(cves_all), cat_counts, sev_counts,
                            max(modified.values(), default=None)))
    print(f"feed catalog: {len(rows)} product pages, {n_feeds} feeds, {len(cves_all)} CVEs → "
          f"{os.path.relpath(args.out, ROOT)}/")


if __name__ == "__main__":
    main()
