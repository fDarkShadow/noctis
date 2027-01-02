<p align="center">
  <img src="https://raw.githubusercontent.com/fDarkShadow/noctis/main/assets/noctis-logo.png" alt="noctis — open-source vulnerability scanner" width="420">
</p>

<h1 align="center">noctis</h1>

<p align="center">
  <strong>Open-source black-box vulnerability scanner, written in Rust and driven by YAML checks.</strong><br>
  It detects CVEs, misconfigurations and exposed services on live hosts, and grades every finding
  by its evidence: an active test that observes the bug, or a version the test reads from the
  service itself (never nmap's guess).
</p>

<p align="center">
  <a href="https://crates.io/crates/noctis"><img src="https://img.shields.io/crates/v/noctis?logo=rust" alt="crates.io"></a>
  <a href="https://github.com/fDarkShadow/noctis/pkgs/container/noctis"><img src="https://ghcr-badge.egpl.dev/fdarkShadow/noctis/size?tag=latest&label=docker%20image" alt="Docker image"></a>
  <a href="https://github.com/fDarkShadow/noctis/actions/workflows/ci.yml"><img src="https://github.com/fDarkShadow/noctis/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://noctis-scanner.dev/feeds/"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FfDarkShadow%2Fnoctis%2Fbadges%2Ffeeds.json&cacheSeconds=1800" alt="Vulnerability tests"></a>
  <a href="https://noctis-scanner.dev/feeds/"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FfDarkShadow%2Fnoctis%2Fbadges%2Fcves.json&cacheSeconds=1800" alt="CVEs covered"></a>
  <a href="https://github.com/fDarkShadow/noctis/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
</p>

<p align="center">
  <a href="https://noctis-scanner.dev/">Documentation</a> ·
  <a href="https://noctis-scanner.dev/installation.html">Installation</a> ·
  <a href="https://noctis-scanner.dev/feeds/">Feed catalog</a> ·
  <a href="https://noctis-scanner.dev/comparison.html">vs Nuclei / OpenVAS</a>
</p>

---

## Try it in one command

With Docker and a clone of this repository:

```sh
docker compose -f examples/demo/compose.yml run --rm scan
```

<p align="center">
  <img src="https://raw.githubusercontent.com/fDarkShadow/noctis/main/assets/noctis-demo.gif" alt="noctis scanning a vulnerable Apache httpd 2.4.49 and an open Redis: CVE-2021-41773, CVE-2021-42013 and the unauthenticated Redis are reported with their QoD scores">
</p>

It starts noctis, a vulnerable Apache httpd 2.4.49 and a Redis without a password, then scans
both with the whole catalog. The first run downloads the images; the scan itself takes under a
minute. The two vulnerable services publish no port: only the demo's own containers reach them.
Stop everything with `docker compose -f examples/demo/compose.yml down`.

To scan a host of your own from an nmap report (only hosts you are allowed to test), with
noctis running and [uv](https://docs.astral.sh/uv/) installed:

```sh
nmap -sV -oX scan.xml 192.168.1.10
uv run examples/noctis_scan.py scan.xml
```

---

## Why noctis?

- **Evidence, graded.** Where it is safe, a check runs an active test and *observes* the
  vulnerable behaviour: a file read through a traversal, an unauthenticated reply, an
  out-of-band callback (not affected by backported patches). Otherwise it reads the banner or page version
  from the target itself, not from nmap, and says so with a lower score. Each finding
  carries its evidence and a Quality-of-Detection (QoD) score from 0 to 100.
- **Each check is a readable YAML file.** One file per vulnerability. You can read it, review
  it in a pull request, or write your own without recompiling.
- **Beyond HTTP.** Raw TCP and UDP with verbatim bytes, TLS, SSH, SNMP, binary protocols,
  multi-step chains and a built-in out-of-band callback server.
- **A built-in web crawl.** One GET-only crawl per web port (links, forms, `robots.txt`,
  `sitemap.xml`; no form submitted, no JavaScript) feeds the crawl-based web application checks.
- **One fast binary with a REST API.** Built in Rust, made for automation and CI/CD, and also
  shipped as a small multi-arch container image with no OS and no shell. The whole catalog
  against one host takes [about a minute and a half and 600 MB of RAM](#performance).

---

## Install

### 1. With cargo (crates.io)

```sh
CFLAGS="-DLIBSSH2_KEX_SHA1_ENABLE -DLIBSSH2_DSA_ENABLE -DLIBSSH2_RSA_SHA1_ENABLE" \
  cargo install noctis --locked   # the CFLAGS enable legacy SSH algorithms
noctis feeds update          # downloads the detection feeds → ~/.local/share/noctis/feeds
noctis serve --port 8080
```

The crate is the engine. `noctis feeds update` installs the matching feed set from the GitHub
Release (sha256-checked); run it again to update. Building needs a stable Rust toolchain plus
`pkg-config` and the libssh2 headers (`sudo apt-get install -y pkg-config libssh2-1-dev` on
Debian/Ubuntu). The `CFLAGS` build the SSH checks with the legacy algorithms (SHA-1 key
exchange, `ssh-dss`) that end-of-life appliances require; see the
[installation guide](https://noctis-scanner.dev/installation.html).

### 2. With Docker

```sh
docker run --rm -p 8080:8080 ghcr.io/fdarkshadow/noctis:latest
```

The static `scratch` image (`linux/amd64`, `linux/arm64`) ships with the feeds at `/feeds`. Mount
`-v ./my-feeds:/feeds` to use your own. Tags: `latest`, `X.Y.Z`, `X.Y`, and `edge` for `main`.

### 3. From source

```sh
git clone https://github.com/fDarkShadow/noctis && cd noctis
cargo build --release
./target/release/noctis serve --port 8080 --feeds-dir tests   # the checkout's feeds
```

The [installation guide](https://noctis-scanner.dev/installation.html) covers
requirements, updates and offline installs.

---

## Run a first scan

Give noctis a host and the services found on it (for example from nmap: a port and a service
name). It runs every feed whose `services:` match against the live service:

```sh
curl -s -X POST http://localhost:8080/scans \
  -H "Content-Type: application/json" \
  -d '{
    "host": "10.0.0.1",
    "services": [
      {"port": 80,  "service": "http"},
      {"port": 443, "service": "https"}
    ],
    "tests": ["vulnerabilities/"]
  }'
# → {"id": "…"}

curl -s http://localhost:8080/scans/<id>/findings
```

```json
[
  {
    "cve_ids": ["CVE-2021-41773"],
    "severity": "critical",
    "confidence": 0.95,
    "qod": 75,
    "evidence": { "response_excerpt": "LFI confirmed — /etc/passwd via path traversal" }
  }
]
```

Feeds tagged `destructive` (they write to or change the target: file upload, mail relay…, or make it
send data to a third party)
are **off by default**; add `"allow_destructive": true` to the request to run them, on a target
you are allowed to modify.

Password brute force (feeds tagged `bruteforce`) is **off by default** too: it can lock accounts
and get the scanner banned. Add `"allow_bruteforce": true` to the request to run it.

`"tests": ["vulnerabilities/"]` finds the installed feeds with all three install methods. Filters
(by CVE, tag or `category`), authenticated scans, webhooks and out-of-band callbacks are
described in the [REST API guide](https://noctis-scanner.dev/usage.html). Feeds that need the site's
pages share one crawl per web port, on by default and limited by the request's `crawl:` field
(`"crawl": {"enabled": false}` turns it off).

---

## What it detects

| | |
|---|---|
| **Vulnerability tests** | **<!-- feed-stats:feeds -->22130<!-- /feed-stats -->**, across <!-- feed-stats:products -->9423<!-- /feed-stats --> product directories |
| **CVE detections** | <!-- feed-stats:cve_feeds -->20065<!-- /feed-stats -->, covering **<!-- feed-stats:cves -->20982<!-- /feed-stats --> distinct CVEs** |
| **Misconfiguration and exposure checks** | <!-- feed-stats:nocve_feeds -->2065<!-- /feed-stats --> |

They cover headline CVEs (Apache, Confluence, F5 BIG-IP, Fortinet, Ivanti, Citrix, VMware,
GitLab, Jenkins…) and protocol-level exposures: unauthenticated Redis, MongoDB, Elasticsearch
or Docker API; SMBv1 and SMB signing; weak TLS and SSH configurations; default credentials, and
more. On web ports, checks that read the crawl look for backup copies of the site's files,
exposed and protected directories, access-control bypasses, injected card skimmers and miners,
and (opt-in, `allow_destructive`) command and SQL injection in the parameters found. Browse and search them by CVE in the
**[feed catalog](https://noctis-scanner.dev/feeds/)**.

A feed is plain YAML. This excerpt is the first check of
[`apache-httpd/CVE-2021-41773.yaml`](https://github.com/fDarkShadow/noctis/blob/main/tests/vulnerabilities/apache-httpd/CVE-2021-41773.yaml):

```yaml
uid: a3c7f4e2-1b9d-4f6a-8e3c-2d5a0f1e9b4c
name: "Apache httpd 2.4.49 Path Traversal / RCE (CVE-2021-41773)"
cves: [CVE-2021-41773]
severity: critical
category: rce
services: [http, https]
confidence_base: 0.30

steps:
  - id: lfi-probe
    action: tcp_connect            # raw bytes: the encoded path is sent verbatim
    port: "{{port}}"
    send: "GET /icons/.%2e/.%2e/.%2e/.%2e/etc/passwd HTTP/1.0\r\nHost: {{target_host}}\r\n\r\n"
    store_as: lfi_resp

  - id: lfi-match
    action: match
    source: lfi_resp.banner
    pattern: "root:[x*!]:0:0"
    on_match:
      finding:
        confidence_delta: 0.65
        qod: 75
        evidence: "LFI confirmed — /etc/passwd via path traversal"
      stop: true
```

[Writing feeds](https://noctis-scanner.dev/writing-feeds.html) documents every
action, variable and the QoD scale.

---

## Performance

Scans of one host with every test in the catalog, on 4 vCPUs:

| Scan | Tasks | Duration | CPU time | Peak RAM |
|------|-------|----------|----------|----------|
| Whole host, concurrency 5 (default) | 28,904 | 1 min 36 s | 50 s | about 600 MB |
| Whole host, concurrency 20 | 28,904 | 1 min 20 s | 55 s | about 600 MB |
| Whole host, concurrency 50 | 28,904 | 1 min 7 s to 1 min 28 s | 44 to 59 s | about 600 MB |
| One web server only | 13,848 | 33 s | 25 s | 473 MB |
| SSH only | 84 | 11 s | 2 s | 57 MB |
| MariaDB only | 1,124 | 3.5 s | 2 s | 72 MB |

The whole host is two web servers (WordPress and Apache httpd 2.4.49), SSH and MariaDB; the
web tests run once per web port. Peak RAM and CPU time are those of the noctis process.
Measured in December 2026 with the targets on the same machine as the scanner. A remote or
slow target takes longer, and more open web ports mean more tasks.

---

## How it compares

noctis sits between **Nuclei** and **OpenVAS**: its checks are data-driven YAML like Nuclei
templates, and its findings are graded with a QoD score like OpenVAS. Unlike either, every finding
states in its QoD whether a step observed the bug or only read a version. Mature scanners still ship more checks and broader coverage; noctis's set is
younger and growing. The details are in
[noctis vs Nuclei vs OpenVAS](https://noctis-scanner.dev/comparison.html).

One lab target (FTP, SSH, SMTP, HTTP, MySQL), 4 vCPUs, December 2026:

| | Duration | CPU time | Peak RAM | Findings |
|---|---|---|---|---|
| noctis | 1 min 5 s | 30 s | 475 MB | 95 |
| Nuclei | 1 min 54 s | 31 s | 920 MB | 29 |
| OpenVAS | 15 min 39 s | 562 s | 837 MB | 116 |

The findings are not equivalent and version findings were not verified: read the
[method and limits](https://noctis-scanner.dev/comparison.html#benchmark) before comparing.

---

## Documentation

| Page | What's in it |
|------|--------------|
| [Installation](https://noctis-scanner.dev/installation.html) | cargo, Docker, source builds, updates, offline installs |
| [Getting started](https://noctis-scanner.dev/getting-started.html) | a first scan, step by step |
| [Usage & REST API](https://noctis-scanner.dev/usage.html) | endpoints, request fields, filters, credentials, OOB, performance |
| [Writing feeds](https://noctis-scanner.dev/writing-feeds.html) | feed format, actions, variables, QoD |
| [Docker](https://noctis-scanner.dev/docker.html) | image tags, feed mounts, compose |
| [Feed catalog](https://noctis-scanner.dev/feeds/) | every check, searchable by CVE and product |

---

## Contributing

New feeds, engine work, mocks and docs are welcome. Start with
[CONTRIBUTING.md](https://github.com/fDarkShadow/noctis/blob/main/CONTRIBUTING.md): it covers
the dev setup and the end-to-end test infrastructure (Ansible + rootless Podman mocks, a true
positive and a true negative for every feed).
[CLAUDE.md](https://github.com/fDarkShadow/noctis/blob/main/CLAUDE.md) is the full authoring
reference.

Questions and ideas go to
[GitHub Discussions](https://github.com/fDarkShadow/noctis/discussions). To report a security
issue in noctis itself, follow
[SECURITY.md](https://github.com/fDarkShadow/noctis/blob/main/SECURITY.md) rather than opening a
public issue.

## Support

noctis is free and open source. If it saves you time, you can
[buy me a coffee](https://buymeacoffee.com/fdarkshadow). It funds new feeds and engine work.

## License

MIT. See [LICENSE](https://github.com/fDarkShadow/noctis/blob/main/LICENSE).
