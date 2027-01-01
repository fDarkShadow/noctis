---
title: "Run your first vulnerability scan with noctis"
nav_title: "Getting started"
description: "Start the noctis daemon, submit a black-box vulnerability scan for a live host over the REST API, and read evidence-graded findings, in a few minutes."
nav_order: 2
---
{% raw %}
# Run your first scan

This guide takes you from an installed noctis to findings on a live host in a few minutes.

## Try the demo

With Docker and a clone of the repository, one command starts noctis, two vulnerable services
and a scan of both:

```sh
docker compose -f examples/demo/compose.yml run --rm scan
```

## From an nmap scan

With noctis running, `examples/noctis_scan.py` (run with [uv](https://docs.astral.sh/uv/)) turns an nmap
report into scan requests, one per host, and prints the findings:

```sh
nmap -sV -oX scan.xml 192.168.1.10
uv run examples/noctis_scan.py scan.xml              # --min-qod 75: observed flaws only
uv run examples/noctis_scan.py scan.xml --fail-on high   # exit code 3 in CI
```

The run ends with its duration and test rate, and the CPU time, peak memory, network and disk
traffic of the noctis daemon (`GET /stats`, Linux).

## 1. Start the daemon

Install noctis first (see [Installation](installation.html)), then start the REST daemon:

```sh
# cargo install
noctis feeds update && noctis serve --host 0.0.0.0 --port 8080

# Docker (feeds bundled at /feeds)
docker run --rm -p 8080:8080 ghcr.io/fdarkshadow/noctis:latest
```

## 2. Submit a scan

Describe the target host and its discovered services, then point at one or more feed paths:

```sh
curl -s -X POST http://localhost:8080/scans \
  -H "Content-Type: application/json" \
  -d '{
    "host": "10.0.0.1",
    "services": [
      {"port": 80,  "service": "http",  "protocol": "tcp"},
      {"port": 443, "service": "https", "protocol": "tcp"}
    ],
    "tests": ["vulnerabilities/"],
    "concurrency": 10
  }' | jq .
```

`"vulnerabilities/"` is the whole feed set. A relative path that doesn't exist from the daemon's
working directory is looked up in the [feeds directory](usage.html#feeds-directory), so this
works with both cargo and Docker. Narrow it to a product (`"vulnerabilities/confluence/"`) or a
single feed file.

## 3. Read the findings

The response contains a scan `id`. Poll it for findings:

```sh
curl -s http://localhost:8080/scans/<id>/findings | jq .
```

```json
[
  {
    "cve_ids": ["CVE-2021-41773"],
    "severity": "critical",
    "confidence": 0.95,
    "qod": 75,
    "evidence": {
      "response_excerpt": "LFI confirmed — /etc/passwd via path traversal"
    }
  }
]
```

{: .note }
> Services are matched against each feed's `services:` field, so only the relevant feeds run on
> each port. A feed with `services: []` runs on every discovered service. A feed may also list
> well-known TCP `ports:` (e.g. `[8291]` for Winbox) to run there whatever service name the
> scanner reported (`unknown`, typically).
> Feeds that need to log in run only when the request carries `credentials`
> (see [Usage](usage.html#authenticated-scans)).

## Next steps

- [Usage & REST API](usage.html) — all endpoints and CLI options.
- [Writing feeds](writing-feeds.html) — author your own detections.
{% endraw %}
