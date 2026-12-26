---
title: "noctis vs Nuclei vs OpenVAS — an open-source alternative"
nav_title: "Comparison"
nav_order: 5.5
description: "How noctis compares to Nuclei and OpenVAS: YAML checks like Nuclei, QoD-graded findings like OpenVAS, every finding graded by its evidence."
---
{% raw %}
# noctis vs Nuclei vs OpenVAS

If you already run **Nuclei** or **OpenVAS** (Greenbone), noctis sits between them:
**data-driven YAML checks like Nuclei**, **evidence-graded findings like OpenVAS**, in a single
Rust binary driven by a REST API. This page explains where it fits, where it doesn't (yet), and
how to use it alongside the tools you already have.

## At a glance

The table is deliberately broad-strokes: each tool covers a wide range. It's about how they
*approach* detection; measurements are in the [benchmark](#benchmark) below.

<div class="cmp-table" markdown="1">

| | **noctis** | Template-based<br>(Nuclei) | Version-based<br>(OpenVAS, Nessus) |
|---|---|---|---|
| **Primary detection signal** | **active tests where it is safe, otherwise the version read from the target itself (not nmap)** | template request → matcher | version / CPE inference |
| **How a check is written** | **YAML feed (plain data)** | YAML template | NASL / compiled plugin |
| **Auditable in code review** | **easy, one file per vulnerability** | easy | hard (large DSL) |
| **Finding confidence** | **QoD 0–100 on every finding** | match = hit | QoD (OpenVAS) |
| **False-positive posture** | **graded: filter on QoD (75+ = observed behaviour)** | low–medium | higher (version inference) |
| **Blind / out-of-band** | **built-in callback server** | yes (interactsh) | limited |
| **Protocol reach** | **HTTP, raw TCP / UDP, TLS, SSH, SNMP** | HTTP, TCP, DNS, SSL, … | broad |
| **Web application crawl** | **built in: one GET-only crawl per web port, shared by the crawl-based web checks** | separate tool (katana) | built in (web mirror) |
| **Shared state between checks** | **none, apart from that crawl: feeds read it, none writes it** | none | knowledge base |
| **Runtime** | **Rust static binary + REST API** | Go CLI | scanner stack / appliance |
| **License** | **MIT** | MIT | OpenVAS GPL · Nessus proprietary |

</div>

## noctis as a Nuclei alternative

Nuclei and noctis share the core idea: **a check is a readable YAML file**, not compiled code.
Both send real requests and match on what comes back. The differences are in what a finding
means and how scans are driven:

- **Graded findings, not hits.** A Nuclei match is a hit. Every noctis finding carries a
  **QoD score** (Quality of Detection, borrowed from OpenVAS): 50 to 70 for a banner or version match, 75 for
  response analysis such as an LFI that returns `/etc/passwd`, 97 for an out-of-band callback
  or confirmed code execution. Triage and CI gates can filter on it.
- **Active tests first, remote version when there is no safe test.** Where a safe active test
  exists (a file read, an unauthenticated reply, a callback) the feed runs it and reports QoD
  75 or more; about three feeds in ten are of that kind, and new ones are written this way
  whenever the bug allows. The others read the version or banner **from the target itself**
  (a service greeting, a login page, a status endpoint), never from nmap's guess, and report
  QoD 70 or less. Almost every feed is tested end to end against a **vulnerable and a patched mock**, and
  the patched mock must produce no finding.
- **Out-of-band built in.** Blind bugs (Log4Shell, SSRF, XXE) call back to noctis's own HTTP
  callback server. No third-party interaction service is involved.
- **A daemon, not a CLI run.** noctis runs as a REST service: `POST /scans` with the services
  you discovered, poll or receive a webhook, read JSON findings. It fits behind an asset
  inventory or a pipeline.
- **Non-HTTP first-class.** Raw TCP with verbatim bytes (encoded path traversals that HTTP
  clients would normalise), binary frames, persistent multi-round-trip sockets, UDP, TLS, SSH
  and SNMP.

**Where Nuclei wins today:** community and web-application coverage. Nuclei has a large
contributor base and a broad set of web templates; noctis's [feed catalog](feeds/) is younger
and still growing.

A template and a feed are compared side by side on the
[Nuclei alternative](nuclei-alternative/) page.

## noctis as an OpenVAS alternative

OpenVAS gives you QoD-graded findings and an enormous plugin feed, and many of its checks infer
vulnerability from a detected version. It runs as a multi-component stack (scanner, manager,
database, feed sync). noctis covers a large share of the same ground with two kinds of feed:
active tests that observe the bug, and remote banner tests that read the version themselves.

- **Active tests where it is safe.** About three feeds in ten observe the bug (an
  unauthenticated reply, a file read, a callback) and report QoD 75 to 100. They are not affected by
  backported patches: a patched server does not misbehave. Filter on `qod >= 75` to keep only those.
- **Remote banner tests that read the target, not nmap.** A QoD 70 feed parses the banner or
  page of the service itself (not nmap's version detection, no detection plugin run first) and
  compares it with the affected range. Like any banner check it cannot see a backported patch,
  which is why it is graded 70 or less and kept apart from the active tests.
- **No knowledge base.** Each feed is standalone and reproducible: no shared state to prime,
  no ordering between checks. The only shared input is the web crawl, which runs once per web
  port when a feed asks for it and which no feed can change.
- **A built-in web crawl.** Generic web application checks (backup files, directories,
  protected paths, injected skimmers and miners, and the opt-in command and SQL injection
  tests) start from one GET-only crawl of the site, not only from fixed path lists.
- **One binary.** A static, few-MB container image (`linux/amd64` and `linux/arm64`), no feed
  sync daemon, no database.
- **Readable checks.** A feed is plain YAML you can review in a pull request, not NASL.

**Where OpenVAS wins today:** breadth and product coverage. Tens of thousands of checks, authenticated local
security checks on hosts, compliance policies, and a full management UI. noctis is a
black-box network scanner and does none of that.

## Benchmark

One measurement, December 2026, on a 4 vCPU machine. The target was an Ubuntu 16.04 container
running vsftpd 3.0.3, OpenSSH 7.2p2, Exim 4.86.2, Apache httpd 2.4.18 and MySQL 5.7.33. Each
scanner was given the same five ports, and the targets were recreated before every run.

<div class="cmp-table" markdown="1">

| | **noctis** | **Nuclei** | **OpenVAS** |
|---|---|---|---|
| **One target, duration** | 1 min 12 s | 1 min 54 s | 15 min 39 s |
| **One target, CPU time** | 100 s | 31 s | 562 s |
| **One target, peak RAM** | 474 MB | 920 MB | 837 MB |
| **One target, findings** | 94 | 29 (28 of them info) | 116 |
| **Three targets, duration** | 1 min 36 s | 5 min 34 s | 16 min 17 s |
| **Three targets, CPU time** | 197 s | 70 s | 1,512 s |
| **Three targets, peak RAM** | 1,336 MB | 1,069 MB | 1,179 MB |

</div>

Settings: noctis with the whole catalog (15,378 tasks per target) and the default concurrency;
Nuclei with templates v10.5.0 (10,935 loaded) and out-of-band checks off; openvasd 23.54.2
with the community feed of 25 December 2026, safe checks and no credentials.

How to read it:

- **The findings are not equivalent.** On one target, 38 CVEs are reported by both noctis and
  OpenVAS, 161 only by OpenVAS and 46 only by noctis. Most of the OpenVAS-only ones are version
  checks noctis does not have yet, mainly for Apache httpd, MySQL and OpenSSH. Nuclei reports 1 CVE here.
- **Version findings were not verified.** Ubuntu backports fixes without changing the version
  number, so some version findings of both noctis and OpenVAS are likely false positives.
- **Active tests are not affected by that.** noctis runs them where it is safe, and reads the
  version from the target itself, never from nmap, for the others.
- **The tools do different work.** OpenVAS does its own service detection and keeps a
  knowledge base; noctis is given the services. OpenVAS also idles at about 670 MB with its
  feed loaded, which its peak includes.
- **RAM** is anonymous and shared memory of the scanner's containers, sampled every 0.2 s.
  A local lab target answers faster than a real network would.

## Using noctis with the tools you already have

noctis doesn't discover ports: you give it the services to test (`port`, `service`,
`protocol`), typically straight from an **nmap** service scan. A common setup:

1. nmap (or your asset inventory) finds the open services.
2. noctis runs the matching feeds against them and returns QoD-graded findings.
3. Keep Nuclei or OpenVAS for breadth; use noctis where you want findings graded by
   their evidence.

To run it from a pipeline, see [vulnerability scanning in CI/CD](vulnerability-scanning-ci-cd/);
for how findings are proven, the [CVE scanner](cve-scanner/) page.

See [Getting started](getting-started.html) to run a first scan, or
[Writing feeds](writing-feeds.html) to turn a check you already have into a noctis feed.

## FAQ

### Is noctis a drop-in replacement for Nuclei?
No. Nuclei templates don't run in noctis. noctis is an
alternative when you want findings graded by evidence (QoD), a REST daemon, and checks proven
against vulnerable and patched mocks.

### Is noctis a replacement for OpenVAS / Greenbone?
For black-box network detection of known CVEs and misconfigurations, it can be. For
authenticated local checks, compliance policies or a management UI, no: noctis doesn't do
those.

### Is noctis free and open source?
Yes. noctis is MIT-licensed, written in Rust, and its source and every check are on
[GitHub](https://github.com/fDarkShadow/noctis).

### Which CVEs does noctis detect?
Search the [feed catalog](feeds/) by CVE ID, product or check name.

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "FAQPage",
  "mainEntity": [
    {"@type": "Question", "name": "Is noctis a drop-in replacement for Nuclei?",
     "acceptedAnswer": {"@type": "Answer", "text": "No. Nuclei templates don't run in noctis. noctis is an alternative when you want findings graded by evidence (QoD), a REST daemon, and checks proven against vulnerable and patched mocks."}},
    {"@type": "Question", "name": "Is noctis a replacement for OpenVAS / Greenbone?",
     "acceptedAnswer": {"@type": "Answer", "text": "For black-box network detection of known CVEs and misconfigurations, it can be. For authenticated local checks, compliance policies or a management UI, no: noctis doesn't do those."}},
    {"@type": "Question", "name": "Is noctis free and open source?",
     "acceptedAnswer": {"@type": "Answer", "text": "Yes. noctis is MIT-licensed, written in Rust, and its source and every check are on GitHub."}},
    {"@type": "Question", "name": "Which CVEs does noctis detect?",
     "acceptedAnswer": {"@type": "Answer", "text": "Search the feed catalog by CVE ID, product or check name at https://noctis-scanner.dev/feeds/."}}
  ]
}
</script>
{% endraw %}
