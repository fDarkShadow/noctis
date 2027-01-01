---
title: "REST API for automated vulnerability scans"
nav_title: "Usage & REST API"
description: "noctis REST API reference: POST /scans with discovered services, filters, credentials, OOB callbacks and webhooks; read evidence-graded findings."
nav_order: 3
---
{% raw %}
# Usage & REST API

## CLI

```sh
noctis serve --host 0.0.0.0 --port 8080     # start the REST daemon

noctis -v  serve ...    # INFO logging
noctis -vv serve ...    # DEBUG logging

noctis feeds update     # install the feed set of this binary's release
noctis feeds path       # print the feeds directory
```

At startup `noctis serve` prints its banner, the listening address and the feeds directory on
stderr. Log messages below WARN stay hidden unless you add `-v`.

### Feeds directory

The engine and the detection feeds ship separately: `cargo install noctis` installs the engine,
and `noctis feeds update` downloads the feed set attached to the matching GitHub Release
(`noctis-feeds.tar.gz`), checks its sha256 and installs it into the feeds directory. It replaces
`vulnerabilities/` and `common/` and leaves other entries alone, so your own feeds can live next
to them (e.g. in `custom/`). The directory is, in order: `--feeds-dir`, the `NOCTIS_FEEDS_DIR` environment
variable, `$XDG_DATA_HOME/noctis/feeds`, then `~/.local/share/noctis/feeds`
(`%LOCALAPPDATA%\noctis\feeds` on Windows). The Docker image sets it to `/feeds`; there,
update the feeds by pulling a newer image tag.

```sh
noctis feeds update --tag latest                  # the newest release instead of this binary's
noctis feeds update --tag v0.5.0                  # a given release
noctis feeds update --archive noctis-feeds.tar.gz # offline: an archive already on disk
```

By default `update` takes the release matching the binary's own version, because a feed can
rely on engine features added in that release. With `--archive`, the digest is checked against
`noctis-feeds.tar.gz.sha256` when that file sits next to the archive.

`serve` resolves a relative entry of a scan request's `tests` against the working directory
first, then against the feeds directory, so `"tests": ["vulnerabilities/"]` runs the installed
set from anywhere. Absolute paths are used as given.

### Out-of-band (blind) detections

Some detections (Log4Shell, SSRF, XXE) confirm a vulnerability through a callback to a server
you control. Enable the built-in OOB server:

```sh
noctis serve --oob --oob-host <public-ip> --oob-port 9090
```

Feeds then use `wait_oob` and the `{{oob_url}}` / `{{oob_token}}` variables. When OOB is not
configured, OOB steps are skipped.

The OOB port answers both HTTP and LDAP: a connection whose first byte is a BER `SEQUENCE`
(`0x30`) is served as LDAP, so a JNDI lookup such as `${jndi:ldap://<oob-host>:<oob-port>/<token>}`
(Log4Shell) is recorded when the target sends its search on the token DN. The bind is accepted
and every search gets an empty result, so the target never loads anything. Open the OOB port to
the targets over TCP; LDAPS (`ldaps://`) is not supported.

## REST API

To drive the API from a pipeline, see [vulnerability scanning in CI/CD](vulnerability-scanning-ci-cd/).

| Method | Route | Description |
|--------|-------|-------------|
| `GET` | `/health` | Health check |
| `GET` | `/stats` | CPU time, memory, disk and network counters of the noctis process (Linux) |
| `POST` | `/scans` | Submit a scan |
| `GET` | `/scans` | List scans |
| `GET` | `/scans/{id}` | Scan status |
| `DELETE` | `/scans/{id}` | Cancel a scan |
| `GET` | `/scans/{id}/findings` | Findings for a scan |

### POST /scans

```json
{
  "host": "10.0.0.1",
  "services": [
    { "port": 80,  "service": "http",  "protocol": "tcp" },
    { "port": 443, "service": "https", "protocol": "tcp" }
  ],
  "tests": ["vulnerabilities/"],
  "concurrency": 10
}
```

| Field | Description |
|-------|-------------|
| `host` | Target IP or hostname (required) |
| `services` | Discovered services — `port`, `service` (nmap name), `protocol` (default `tcp`). At least one required |
| `tests` | One or more feed files or directories to run |
| `concurrency` | Parallel tasks, 1–100 (default 5) |
| `webhook_url` | *(optional)* URL notified when the scan completes |
| `filters` | *(optional)* exclude by `exclude_uids`, `exclude_cve`, `exclude_categories`, `exclude_tags`. Categories are a closed list — e.g. `hardening` (TLS / headers / legacy protocols), `default-credentials` (login attempts), `exposure`; see [categories](writing-feeds.html#categories) |
| `allow_destructive` | *(optional, default `false`)* run feeds tagged `destructive` — tests that write to or change the target (file upload, persistent injection, mail relay…). Skipped otherwise; see [destructive tests](#destructive-tests) |
| `detectors` | *(optional, default none)* detector files or directories, e.g. `["detectors/"]`: skip the tests they gate on ports where they find nothing; see [performance](#performance) |
| `allow_bruteforce` | *(optional, default `false`)* run feeds tagged `bruteforce` (password guessing); see [brute force tests](#brute-force-tests) |
| `oob` | *(optional)* `enabled`, `host`, `port` — per-scan OOB callback server |
| `credentials` | *(optional)* `username`, `password`, `token` for authenticated feeds — see below |
| `crawl` | *(optional)* limits of the web crawl that crawler-based feeds read — see below |

### Destructive tests

A feed tagged `destructive` writes to or changes the target and has no harmless proof: it
uploads a file, stores a payload, relays a mail or modifies a setting. The tag also covers a
test that makes the target send data to a third party. These feeds are
**disabled by default**: without `"allow_destructive": true` in the request no task is created
for them. Enable them only on a target you are authorized to modify:

```json
{ "host": "10.0.0.1", "services": [{"port": 80, "service": "http"}],
  "tests": ["vulnerabilities/"], "allow_destructive": true }
```

`destructive` is distinct from the `intrusive` tag, which only labels a heavier probe
(for example a real login with a default account that can lock it) and still runs by default; exclude it with
`filters.exclude_tags: ["intrusive"]`. `filters.exclude_tags: ["destructive"]` has no extra
effect when `allow_destructive` is off.

### Brute force tests

A feed tagged `bruteforce` tries a list of user / password pairs (for now SSH). It can lock
accounts and get the scanner's address banned, so it is **disabled by default**: without
`"allow_bruteforce": true` in the request no task is created for it.

```json
{ "host": "10.0.0.1", "services": [{"port": 22, "service": "ssh"}],
  "tests": ["vulnerabilities/"], "allow_bruteforce": true }
```

The short default-account checks (`category: default-credentials`) are not affected and
still run by default.

### Authenticated scans

```json
"credentials": { "username": "admin", "password": "s3cr3t" }
```

All three fields are optional, but at least one of `username` / `token` must be set and a
`password` needs a `username`; an empty `username` or `token` is rejected with `422`. Feeds read them as
`{{cred_username}}`, `{{cred_password}}`, `{{cred_token}}` and test `{{cred_enabled}}`. A feed
marked `requires_credentials: true` is skipped when no credentials are sent.

{: .note }
> Credentials are write-only. They never appear in `GET /scans`, webhook payloads or `Debug`
> output, and password / token values are replaced by `<redacted>` in findings and engine
> logs, including their lowercase hex and percent-encoded forms and the Basic-auth base64 of
> `username:password`. Other encodings a feed builds itself are not recognised. A secret
> under 8 bytes (a default password such as `admin`) is masked only as a whole token,
> so `administrator` stays readable.

### Web crawl

Some feeds (generic web application checks) start from a crawl of the site: noctis fetches
`/`, follows links, frames and redirects, reads `robots.txt` and `sitemap.xml` for more paths,
and records every page, form, query parameter and directory it sees. It only sends `GET`
requests, stays on the scanned scheme, host and port, never submits a form and never runs
JavaScript. The crawl runs once per HTTP port and scan, and only when a selected feed needs
it; every such feed reads the same result.

Feeds that read it: `general/web-mirroring` (CGI scripts and forms in use),
`general/web-directory-scanner` (directories, with a list of common names),
`general/cern-httpd-access-control-bypass` (401/403 paths served as `//x` or `/./x`),
`general/http-backup-files-crawled` and `general/http-backup-files-unconfirmed` (backup
copies of the crawled files), `general/coinhive-js-miner` and
`general/compromised-webapp-skimmer` (miner and card-skimmer scripts in the pages), and, only
with `allow_destructive: true`, `generic-http/generic-http-command-injection` and
`generic-http/generic-http-sql-injection` (their GET parameters; links and forms carrying an
action word such as delete or logout are skipped).

```json
"crawl": { "max_pages": 300, "time_budget_secs": 120 }
```

| Field | Default | Meaning |
|-------|---------|---------|
| `enabled` | `true` | `false` sends no crawl request; crawler-based feeds then find nothing |
| `max_depth` | `3` | link hops from `/` (0–10) |
| `max_pages` | `150` | pages requested at most (1–5000), plus `robots.txt` and up to 3 sitemaps |
| `time_budget_secs` | `60` | wall-clock budget of the whole crawl (1–3600) |
| `concurrency` | `4` | requests in flight at once (1–32) |
| `request_timeout_secs` | `10` | timeout of one request (1–120) |
| `respect_robots` | `false` | skip the paths `robots.txt` disallows for every agent (they are crawled by default, like any security scanner) |
| `exclude` | `logout`, `logoff`, `signout`, `delete`, `remove`, `destroy`, `reset`, `shutdown`, `reboot`, `restart`… | case-insensitive substrings of path + query never requested; setting it replaces the list |

### Findings

Each finding carries the CVE id(s) (possibly empty for a misconfiguration), a severity, a
confidence in `[0,1]`, a [QoD score](writing-feeds.html#confidence--qod), and evidence.

{: .note }
> Confidence is `confidence_base + confidence_delta`, clamped to `[0, 1]`. The QoD reflects *how*
> the detection was proven — see [Writing feeds](writing-feeds.html).

## Performance

Scans of one host with every test in the catalog, on 4 vCPUs. The whole host is two web
servers (WordPress and Apache httpd 2.4.49), SSH and MariaDB.

| Scan | Tasks | Duration | CPU time | Peak RAM |
|------|-------|----------|----------|----------|
| Whole host, concurrency 5 (default) | 28,904 | 1 min 36 s | 50 s | about 600 MB |
| Whole host, concurrency 20 | 28,904 | 1 min 20 s | 55 s | about 600 MB |
| Whole host, concurrency 50 | 28,904 | 1 min 7 s to 1 min 28 s | 44 to 59 s | about 600 MB |
| One web server only | 13,848 | 33 s | 25 s | 473 MB |
| SSH only | 84 | 11 s | 2 s | 57 MB |
| MariaDB only | 1,124 | 3.5 s | 2 s | 72 MB |

Each figure is for the noctis process alone: wall-clock time of the scan, user plus system
CPU time, and peak resident memory. Every configuration ran twice with the same findings; the
table gives the average, or the range when the two runs differed by more than a few seconds.

Measured in December 2026, with the targets on the same machine. Expect longer scans against a
remote target, where more of the time is spent waiting for replies, including step timeouts
(10 s by default) against services that don't answer the way a test expects. Every web port
adds a run of the web tests.

Within one scan, the reply to a plain `GET` (no body, custom header or query string) is shared
for up to a minute by the tests that have only read so far, so the home page or a plugin's
`readme.txt` is not fetched again by every test that looks at it. A test that builds a request
from what it reads (a login token, a nonce) always fetches its own, and replies that set a
cookie, ask for authentication or are errors other than `404` are never shared.

A *detector* skips the tests of something that is not there. It is an ordinary test with a
`gates:` list of tags: with `"detectors": ["detectors/"]` in the request (`--skip-absent-apps`
in the example script), each detector runs once per port, and the tests carrying one of its
tags are skipped where it reports nothing. Its own finding is not part of the results.

The shipped `detectors/wordpress.yaml` covers the WordPress core, plugin and theme tests, about
four web tests in ten. It reads the scan's web crawl, then looks in `/`, `/wordpress`, `/blog`,
`/wp`, `/shop`, `/cms` and `/site`, and counts a port that does not answer clearly as having
WordPress. A WordPress the site does not link to, in another directory or with its usual marks
hidden, is missed.

`detectors/joomla.yaml` does the same for the Joomla tests, looking in `/`, `/joomla`, `/cms`,
`/portal`, `/shop`, `/site`, `/store` and `/ekrishta`. It saves little (a few percent): other products have too few
requests of their own to be worth a detector.

To go faster, narrow `tests` to the products you run. Raising `concurrency` (up to 100) helps
most against slow targets; on this local one it saved little.
The server indexes the feeds on the first scan that reads them (about 2 s for the whole
catalog), then loads only the tests a scan runs, chosen by its services and filters. Edited
files and `noctis feeds update` are picked up by the next scan, without a restart.
{% endraw %}
