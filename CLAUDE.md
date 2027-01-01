# noctis — CLAUDE.md

Working instructions for Claude Code on this project.

> **Autonomous agents** — read this file in full before writing a single line of code.
> It documents every convention, pitfall, and pattern you need. Existing feeds and mocks
> in `tests/vulnerabilities/` and `infra/docker/` are your primary reference — copy and adapt them
> rather than inventing new patterns.

## Architecture

```
noctis/
├── src/                    # Rust engine
│   ├── main.rs             # Entrypoint — subcommand: serve
│   ├── cli.rs              # Clap — ServeArgs
│   ├── api/                # REST API (axum 0.8) — POST/GET /scans
│   ├── scan/               # Scan orchestration
│   │   ├── manager.rs      # ScanManager — submit, execute, matched_services
│   │   ├── request.rs      # ScanRequest, DiscoveredService, ScanFilters
│   │   └── state.rs        # ScanState, ScanStatus, ScanSummary
│   ├── engine/             # YAML test execution engine
│   │   ├── runner.rs       # Runner::run() — iterates steps
│   │   ├── context.rs      # Context — vars, findings, target_host/port
│   │   ├── step.rs         # Dispatch by action
│   │   ├── finding.rs      # handle_outcome(), build_finding()
│   │   └── actions/        # http, connect (tcp/tls/starttls/ssh/ssh_exec/snmp/dialogue/syn), udp, logic (match/script/set_var/sleep), oob
│   ├── model/              # Structs deserialized from YAML
│   │   ├── test_def.rs     # TestDef — metadata + steps + services
│   │   ├── step.rs         # Step — all fields of a step
│   │   ├── finding.rs      # Finding, Vulnerability, Evidence
│   │   └── severity.rs     # Severity enum
│   ├── checks/             # Low-level network primitives
│   │   ├── http.rs         # reqwest wrapper
│   │   ├── tcp.rs          # connect_and_grab() — raw socket
│   │   ├── tls.rs          # rustls — cert/cipher inspection
│   │   └── ssh.rs          # libssh2 — banner + auth methods
│   ├── loader/             # YAML loading + resolution (includes, glob); cache.rs: shared feed index
│   ├── expr/               # {{var}} templates and Rhai scripts
│   ├── crawl/              # Web crawler behind http_crawl — one crawl per origin and scan
│   └── oob/                # OOB callback server — HTTP + LDAP (JNDI) on one port
├── tests/                  # YAML feeds
│   ├── vulnerabilities/    # <product>/<id>.yaml — one file per vulnerability, 0..N CVEs each
│   │   └── .feed-shas.json # sha256 lockfile — see scripts/check_feeds.py
│   └── common/             # Reusable includes
├── scripts/
│   ├── gen_mocks_manifest.py # generates infra/docker/MOCKS.md (mock → consumer feeds)
│   ├── gen_bake.py           # generates infra/bake/mocks.hcl — task bake-gen
│   ├── check_feeds.py        # sha lockfile + uid-uniqueness + feed lint — task feeds-check
│   ├── check_cvss.py         # feed cvss vs cached NVD v3.x scores (data/nvd-cvss.json) — task feeds-cvss
│   ├── feed_stats.py         # feed / CVE counters for README + Pages — task feeds-stats
│   ├── gen_feed_catalog.py   # Pages feed catalog docs/feeds/ (git-ignored, built by pages.yml) — task docs-catalog
│   └── release_highlights.py # counts block at the top of the GitHub Release notes (release.yml)
└── infra/                  # Reproducible test infrastructure
    ├── Taskfile.yml         # task test ID=CVE-XXXX / task test-all / task mocks-manifest
    ├── playbooks/           # 00-build / 01-start-servers / 10-<product>-<id> / 99-stop-servers
    ├── bake/mocks.hcl       # docker-bake targets for every mock (generated — task bake-gen)
    ├── roles/common_docker/ # Generic role: find port → REST POST /scans → assert → teardown
    ├── inventories/         # <product>/<id>/hosts.yml — one directory per vulnerability
    └── docker/              # Vuln/patched Dockerfiles per product; MOCKS.md (generated)
        └── _base/python-mock/ # noctis/py-mock-base — shared base + mocklib.py for Python mocks
```

## Essential commands

```sh
cargo build                           # debug build
cargo test                            # unit tests
cargo clippy -- -D warnings           # lint

# REST daemon
noctis serve --host 0.0.0.0 --port 8080

# End-to-end tests (from infra/)
task test ID=CVE-2021-41773           # TP + TN for one vulnerability
task test-all                          # all vulnerabilities
task build                             # build local mock images (podman build)
task mocks-manifest                    # regenerate infra/docker/MOCKS.md
task bake-gen                          # regenerate infra/bake/mocks.hcl (-- --check to verify)
task feeds-check                       # sha lockfile, uid uniqueness, feed lint (includes, categories, refs)
task feeds-check -- --write            # regenerate the lockfile after an intentional feed edit
task feeds-cvss                        # feed cvss vs NVD v3.x (cached); -- --refresh fetches new CVEs
task feeds-stats                       # count feeds / CVEs / products
task feeds-stats -- --write            # refresh the <!-- feed-stats:* --> counters in README.md + docs/
task docs-catalog                      # generate the Pages feed catalog (docs/feeds/, git-ignored) for a local preview
```

## Key data model

### ScanRequest
```rust
pub struct ScanRequest {
    pub host: String,
    pub services: Vec<DiscoveredService>,  // required, min 1
    pub tests: Vec<String>,
    pub concurrency: usize,
    // + webhook_url, oob, filters
    pub credentials: Option<Credentials>,  // write-only — never serialized, Debug-redacted
}

pub struct Credentials {      // at least one of username/token; password needs username
    pub username: Option<String>,
    pub password: Option<String>,
    pub token: Option<String>,
}

pub struct DiscoveredService {
    pub port: u16,
    pub service: String,   // "http", "https", "ssh", etc.
    pub protocol: String,  // "tcp" (default)
}
```

### TestDef (YAML)
```yaml
uid: <uuid-v4-stable>          # immutable identifier
cves: []                       # zero, one, or many CVE IDs — see examples below
services: [http, https]        # ports targeted by nmap service name
confidence_base: 0.30          # confidence before steps run
requires_credentials: false    # true → skipped (no task) when the request has no credentials
```

`cves` cardinality — a feed is a **vulnerability test**, not a "CVE test":
```yaml
cves: []                                       # misconfiguration / heuristic check, no CVE
cves: [CVE-2021-44228]                         # the common case — exactly one CVE
cves: [CVE-2023-46805, CVE-2024-21887]         # a chain tracked by multiple CVE IDs
```
`category` (required, closed vocabulary — see below) classifies a feed regardless of `cves` —
e.g. `category: exposure` on a 0-CVE check, or `category: auth-bypass` alongside a CVE.

`category` uses a **closed vocabulary**, enforced by `scripts/check_feeds.py` — pick an
existing value, never a synonym (`filters.exclude_categories` matches the exact string, so
`sql-injection` would escape an `exclude_categories: [sqli]` filter):

| category | Use for |
|----------|---------|
| `exposure` | A service or data reachable without authentication, or a feature open to abuse (`redis-unauthenticated`, `smtp-open-relay`, `ntp-monlist`) |
| `hardening` | Weak protocol / security posture that grants no access on its own (`tls-weak-config`, `http-security-headers`, `smbv1-enabled`, `ssh-weak-auth`) |
| `default-credentials` | The feed logs in to an account with default or hardcoded credentials — intrusive, can lock accounts (SNMP community guessing stays `exposure`) |
| `auth-bypass` | Authentication or authorization bypass |
| `rce` | Code / command execution, including command injection, upload-to-RCE and arbitrary file write — these probes may write on the target |
| `sqli` | SQL injection |
| `file-read` | Arbitrary file read: path traversal, LFI, file download/disclosure |
| `xss` | Cross-site scripting |
| `ssrf` | Server-side request forgery |

Feeds in `general/` use only `exposure`, `hardening` or `default-credentials`. Every feed
sets a `category` — `task feeds-check` fails without one (only `CATEGORY_EXEMPT` in
`scripts/check_feeds.py`, a DoS check no value fits, is exempt) — and a non-empty
`description:`, which is the text of the feed's page in the Pages catalog: say what the
feed sends and what confirms the finding. That text (and `name`, and each finding's `title` /
`description` / `remediation`) is published as-is, so it never mentions where the feed came
from — no NASL, OpenVAS, Greenbone, OID `1.3.6.1.4.1.25623…` or "ported from"; keep
that in the `#` header comment and `references:`. `task feeds-check` rejects these terms
(a feed under an `openvas/` / `greenbone/` / `gvm/` product directory may name the product). Add a value (to the `category.enum` in `schemas/feed.schema.json` — `check_feeds.py` reads it from there — and to the tables here and in `docs/writing-feeds.md`) only
when a scan operator genuinely needs to exclude that group on its own.

### `destructive` tag (opt-in)
A feed that **writes to or changes the target** with no benign proof (file upload, persistent
injection, mail relay, setting change) carries `destructive` in `tags:`. The engine skips it
(no task) unless the request sets `allow_destructive: true` (`ScanRequest`, default `false`;
`skip_destructive` in `src/scan/request.rs`). Distinct from `intrusive` (informational, still
runs by default). In an inventory, set `noctis_allow_destructive: true` on the host so the
role sends it; the patched/clean host needs it too.

### `bruteforce` tag (opt-in)
A feed that guesses passwords (more than a few known default pairs) carries `bruteforce` in
`tags:`. The engine skips it unless the request sets `allow_bruteforce: true` (inventory:
`noctis_allow_bruteforce: true`, on the patched host too).

### Service → port matching
- Feed `services: []` → runs on **all** discovered ports
- Feed `services: [http]` → only ports whose `service == "http"`
- Feed `services: [winbox]` + `ports: [8291]` → ports whose service is `winbox` **or** whose
  TCP port is 8291, whatever its service name (nmap reports many well-known non-IANA ports as
  `unknown`). One task per port even when both match; `ports:` has no effect with `services: []`
- No match → feed does not run (no task created)

### Context variables (injected automatically)

| Variable | Value |
|----------|-------|
| `{{target_host}}` | Target IP / hostname |
| `{{port}}` | Port of the matched service |
| `{{scheme}}` | `http` or `https` — derived from the service name |
| `{{oob_token}}` | UUID unique to this test run |
| `{{oob_url}}` | Full OOB callback URL |
| `{{oob_host}}` | OOB server host (only when `--oob` is configured) |
| `{{oob_port}}` | OOB server port |
| `{{oob_enabled}}` | `true` when OOB is active, `false` otherwise |
| `{{cred_enabled}}` | `true` when the scan request carries `credentials`, `false` otherwise |
| `{{cred_username}}` | `credentials.username` — only set when supplied |
| `{{cred_password}}` | `credentials.password` — only set when supplied |
| `{{cred_token}}` | `credentials.token` — only set when supplied |
| `service_ports` | Map service name → port of every service in the request (first port per name, always set). Use from a `script`: `if "snmp" in service_ports { service_ports["snmp"] } else { 161 }` — a feed on one service reaching another (see `tests/vulnerabilities/zte-zxv10/CVE-2014-0329.yaml`) |

`{{port}}` and `{{scheme}}` are injected **from the matched service**, before `seed_vars()`
(so are the `cred_*` vars — a feed's `vars:` can't shadow them).
YAML feeds must not redefine `port:` or `scheme:` in their `vars:` section — they would be overwritten.

### `tcp_connect` and HTTPS
`tcp_connect` auto-detects TLS from `{{scheme}}`: when the matched service is `https`, the raw TCP connection is wrapped in TLS (self-signed certs are accepted via `NoCertVerifier`). No change needed in the YAML — the same step works for both HTTP and HTTPS targets.

### Legacy TLS servers (TLS 1.0/1.1, static-RSA key exchange)
rustls (the default stack) has no RSA key exchange and no TLS 1.0/1.1. When its handshake
fails, the engine reconnects and retries with OpenSSL at security level 0 (`src/checks/legacy_tls.rs`,
#2446): `tcp_connect`, `tcp_dialogue`, `tcp_open` with TLS, `tls_check`, and `http_request`
steps with `tls_insecure: true` (the legacy path never checks certificates). `tcp_starttls`
has no retry (the cleartext prelude cannot be replayed). Both stacks report
`protocol_version` as `TLSv1_0`…`TLSv1_3`; `cipher_suite` is the IANA name for TLS ≤ 1.2 on
both (`TLS_RSA_WITH_AES_128_GCM_SHA256`), but TLS 1.3 suites differ (rustls
`TLS13_AES_128_GCM_SHA256`, OpenSSL `TLS_AES_128_GCM_SHA256`): don't match on that prefix.
`tls_check` now also reports a server whose certificate fails verification
(`cert_valid: false`) instead of erroring; a scan by IP address skips the name check. The
static Alpine OpenSSL of the Docker image may lack 3DES/RC4, so servers offering only those
can still be out of reach. CI mocks speak modern TLS, so this path is covered by unit tests
(`legacy_tls::test_server`).

## YAML feed conventions

### Required structure
```yaml
uid: <uuid-v4>          # stable, unique, never change
name: "..."              # what is detected — e.g. "NUUO NVR users_xml.php backdoor account disclosure"
description: "..."       # required: what the feed detects and how (shown on its catalog page)
category: rce            # required — closed vocabulary, see above
cves: [CVE-XXXX-XXXXX]  # [] if no CVE applies, or several for a chain
cvss: 9.8               # NVD v3.x base score of the proven CVE; omit if cves is empty
severity: critical
confidence_base: 0.30   # low — steps raise it
tags: [...]
services: [http, https] # always set
# ports: [8291]         # optional — also run on these TCP ports whatever their service name
author: noctis
version: "1.0.0"

steps:
  - id: probe
    action: tcp_connect | http_request | match | ...
```

### Confidence levels (QoD)
| QoD | Meaning |
|-----|---------|
| 50  | General detection (banner/version) |
| 70  | Banner match |
| 75  | Response analysis (LFI /etc/passwd) |
| 97  | OOB callback or confirmed RCE |
| 100 | Full exploit |

`confidence_base + confidence_delta` is clamped to `[0.0, 1.0]`.

### Path traversal → always use `tcp_connect`
**Reqwest normalises URLs**: `%2e` → `.` then resolves `../` before sending.
For any CVE with an encoded payload in the path (`%2e`, `%2f`, etc.),
use `tcp_connect` with `send:` in verbatim HTTP/1.0:

```yaml
- action: tcp_connect
  port: "{{port}}"
  send: "GET /icons/.%2e/.%2e/.%2e/etc/passwd HTTP/1.0\r\nHost: {{target_host}}\r\n\r\n"
  store_as: resp

- action: match
  source: resp.banner    # correct field — not resp.data
  pattern: "root:.*:0:0"
```

### `tcp_connect` — result fields
The result stored via `store_as` is a `TcpResult`:
```
resp.connected   bool
resp.banner      string | null   ← always use .banner, not .data
resp.duration_ms u64
```

### `http_request` — result fields
The result stored via `store_as` is an `HttpResult`:
```
resp.status      integer         ← HTTP status code (200, 404, …)
resp.body        string          ← response body as UTF-8
                                   text/* or untyped replies: CR CR…LF becomes CRLF, a lone CR
                                   becomes LF, so line anchors work (crawl bodies too)
                                   a reply with `Content-Encoding: gzip` is decoded (8 MiB max)
resp.headers     map             ← response headers, keys lowercased
                                   e.g. resp.headers["x-powered-by"]
resp.duration_ms u64             ← request sent → full body read (not just headers)
resp.http_version string         ← "1.1" or "2" — protocol the reply came over
resp.body_md5    string          ← MD5 (lowercase hex) of the RAW body bytes — fingerprint a favicon/image
                                   (`body` is lossy UTF-8, so `md5(resp.body)` is wrong for binary files)
```

**Shared GETs** (`src/engine/shared_get.rs`): a `GET` / `HEAD` step with no `body:`,
`headers:` or query string may be answered with the reply another test of the scan got for
that URL in the last 60 s. A test reads for itself once it has done anything else (POST,
custom header, query, socket step, `sleep`, `wait_oob`) or on a second read of a URL, and a
feed never shares when it reads `.duration_ms` or puts a computed value (anything but
built-ins, `vars:` and fixed loop variables) in a request. Only 2xx, 3xx and 404 replies
without `Set-Cookie` / `WWW-Authenticate` are shared. A test that must see a change made
outside its own steps has to send a header or a query string; a test counting the requests a
server receives must account for this.

All `http_request` steps of a scan with the same `follow_redirects` / `tls_insecure` /
`timeout_secs` / `http_version` share one client, so kept-alive connections are reused across
tests (idle ones are dropped after 1 s; no cookie store). A check that needs a connection of
its own uses `tcp_connect` or `tcp_open`.

`http_version: "2"` on the step forces HTTP/2 only: ALPN `h2` over TLS, prior knowledge
over cleartext. The step fails (`on_failure`) when the server does not speak it, there is
never a silent HTTP/1.1 fallback (the legacy OpenSSL retry is HTTP/1.1 only and is skipped).
Default `"1.1"`. Every request (and the web crawl) sends `User-Agent: noctis` unless the step's
`headers:` set one — some applications fail without it (phpMyFAQ 3.1+ answers 500), so a mock of
such a product should too. `tcp_connect` sends exactly what the feed writes. Header values go out verbatim (e.g. a raw `Range: bytes=0-,0-`); on h2
names are lowercased on the wire.

In `condition:` and `script` code, read a stored result with **dot notation**:
`resp.status == 200`, `resp.headers["content-type"]`, `resp.body`. The engine does
**not** flatten it into `resp_status` / `resp_body` / `resp_headers` — those names are
undefined. In a `condition:` the error reads as false and the step or finding silently
never fires; in `code:` the test aborts with an error; as a `source:` the literal
`{{resp_body}}` text is matched (#1103). `task feeds-check` rejects a `<store_as>_<field>`
reference in `condition:`, `code:` and `source:`.

A `script` step that reads the `store_as` result of an earlier step which never arrived (no
reply, or its `condition:` was false) is skipped, without error, and stores nothing; the test
goes on. In a detector (`gates:`) it stays an error, which counts as "present".

### Legacy SSH algorithms
`.cargo/config.toml` passes `-DLIBSSH2_KEX_SHA1_ENABLE -DLIBSSH2_DSA_ENABLE -DLIBSSH2_RSA_SHA1_ENABLE`
through `CFLAGS` to the vendored libssh2, so `ssh_check` / `ssh_exec` can handshake with EOL
appliances offering only SHA-1 key exchange / `ssh-dss` (modern servers still get modern
algorithms). An explicit `CFLAGS` (or `CFLAGS_<target>` / `TARGET_CFLAGS`) in the build environment replaces it — keep the three flags;
`checks::ssh::tests::legacy_algorithms_compiled_in` and the Dockerfile's grep fail without them.
A legacy-only SSH mock: `infra/docker/juniper-screenos-mock` with `JUNIPER_SSH_LEGACY=1`
(paramiko pinned < 4, which still serves group14-sha1 + ssh-dss).

### `ssh_check` — result fields
```
resp.banner          string | null   ← SSH version string (e.g. "SSH-2.0-OpenSSH_9.5")
resp.auth_methods    [string]        ← ["publickey", "password", …]
resp.connected       bool
```

### `tcp_dialogue` — result fields
Line protocols (FTP/SMTP/Telnet/POP3/IMAP/Redis) via `commands: [...]` + `read_banner`,
**or** a single binary frame via `send_hex: "<hex>"` (its reply in `response_hex`).
```
resp.connected     bool
resp.banner        string | null   ← greeting, when read_banner is true
resp.responses     [string]        ← one text reply per command / frame
resp.transcript    string          ← full text transcript
resp.response_hex  string | null   ← raw reply bytes as hex — use for binary protocols
```

### Shared greetings (listen-only feeds)
When a feed's single network step only reads the greeting (`tcp_open` + `read_banner`,
`tcp_connect` without `send`, `tcp_dialogue` without `commands`/`send_hex`, no `loop:`), the
scan reads it once per port and shares the result (`src/engine/greeting.rs`). Generic, no
protocol knowledge. Anything that sends, or looks at the port twice, reads for itself.

### `tcp_open` / `tcp_send` / `tcp_close` — persistent multi-round-trip socket
Keeps **one** TCP/TLS connection open across several steps so a later frame can be
*computed from* an earlier reply — the building block for binary challenge–response
protocols (Erlang distribution/epmd, and any custom binary protocol a NASL port needs).
Mirrors NASL's `open_sock_tcp` / `send` / `recv` / `close`. Prefer `tcp_dialogue` when a
single up-front frame or a fixed command list is enough; reach for these only when a
frame depends on a value a previous reply produced.

- **`tcp_open`** — open a socket, kept under `handle:` (default `"sock"`; several sockets
  may be open at once). TLS: explicit `tls:` wins, else auto from an `https` scheme (same
  as `tcp_connect`). `read_banner:` (default **false**, unlike `tcp_dialogue`) reads a
  greeting first. Runs `on_failure` if the connect fails. `reserved_source_port: true`
  binds the local end to a port in 512–1023 first, as BSD r-services (rsh/rlogin) demand
  (NASL `open_priv_sock_tcp`); it needs root or CAP_NET_BIND_SERVICE in the scanner and
  otherwise falls back to an ephemeral port — `resp.local_port` says which one was used.
- **`tcp_send`** — write one frame on `handle:` and read one reply. Payload: `send_hex:`
  (binary, templated then hex-decoded) wins over `send:` (text, templated). Templates
  resolve **at send time**, so `send_hex: "{{digest}}"` can carry a value a prior `script`
  step computed. Runs `on_success` when a reply arrived (`responded == true`), else
  `on_failure` (also when the handle is unknown or the write failed). For a length-prefixed
  protocol set `reply_framing: nbss` (SMB over TCP) or `dcerpc` (connection-oriented DCE/RPC):
  the read ends as soon as the announced frame is in, instead of after the 500 ms idle gap —
  needed when a feed exchanges hundreds of frames (`netlogon/CVE-2020-1472.yaml`).
- **`tcp_starttls`** — upgrade the cleartext socket `handle:` to TLS in place (STARTTLS,
  `AUTH TLS`, LDAP StartTLS, a vendor init frame before TLS…): a TLS client handshake on the
  same connection, any certificate accepted, bounded by `timeout_secs`. Later `tcp_send`
  steps on the handle go over TLS. `on_success` when the handshake completed, else
  `on_failure` with `resp.error` set (unknown handle; already TLS — the socket is kept as
  it was; handshake failure — the handle is dropped). Gate later steps on `tls.upgraded`.
- **`tcp_close`** — drop the socket. Idempotent; closing an unknown handle is not an error.

Reply reads (`tcp_dialogue`, `tcp_send`, `tcp_open` + `read_banner`) wait up to the step's
`timeout_secs` for the **first** reply byte, then end on a 500 ms idle gap / EOF / 64 KiB
(a peer that closes ends the read at once). A read that gets no reply therefore costs the
full `timeout_secs` (default 10), and `tcp_open` spends it twice at most (connect, then
greeting). Keep it short on drain reads and on greeting reads of feeds that run on
`unknown` ports, where most services never greet. A timing
proof that must see a read come back *before* a delayed reply sets a short `timeout_secs`
on that read (`tests/vulnerabilities/spamass-milter/CVE-2010-1132.yaml`).

Between `tcp_send` steps, compute the next frame in a `script` step with the existing
builtins: `u32be(substr(resp.response_hex, <hexoff>, <hexoff+7>))` parses a big-endian
u32 at a byte offset (hex offset = byte × 2), and `md5(...)` / `pack` build the reply.
See `tests/vulnerabilities/couchdb/CVE-2022-24706.yaml` for the full Erlang-cookie flow.
For a single request/reply, parse `tcp_dialogue`'s `response_hex` the same way and return a
map from the `script` (`#{ dialect: ..., signing_required: ... }`) that later steps read as
`neg.signing_required` — see `tests/vulnerabilities/general/smb-signing-not-required.yaml`,
whose parse logic is unit-tested against canned replies in `src/expr/rhai.rs`. Guard a missing
reply with `type_of(resp.response_hex) == "string"` (it is `()` when nothing came back).

```
# tcp_open  (store_as)
resp.connected     bool
resp.banner        string | null   ← greeting text, when read_banner is true
resp.banner_hex    string | null   ← greeting bytes as hex
resp.local_port    int             ← source port used (< 1024 when reserved_source_port got one)
resp.local_ip      string | null   ← source IP the target sees (for protocols that embed the client address)
resp.tcp_timestamps bool | null    ← TCP timestamps negotiated (scanner's TCP_INFO, Linux only; false too when the scanner disabled them)

# tcp_starttls  (store_as)
resp.upgraded         bool            ← the handshake completed on the handle
resp.protocol_version string | null   ← e.g. "TLSv1_3"
resp.cipher_suite     string | null
resp.cert_subject     string | null   (also cert_issuer, cert_expiry — never verified)
resp.cert_sans        [string]
resp.error            string | null   ← why it was not upgraded

# tcp_send  (store_as)
resp.sent          bool            ← the handle was open and the frame was written
resp.responded     bool            ← at least one reply byte arrived
resp.response      string | null   ← reply as lossy text
resp.response_hex  string | null   ← reply bytes as hex — use for binary offset parsing
resp.length        int
```

### `udp_probe` — result fields
Datagram send/recv (DNS, NTP, memcached). `send_hex` takes precedence over `send`.
```
resp.responded     bool
resp.response      string | null   ← reply as (lossy) text
resp.response_hex  string | null   ← reply as hex
resp.length        int
resp.local_port    int             ← source port used (the requested one when it could be bound)
```
`source_port: <u16>` on the step binds the local socket to that port first, for services that only
answer a client on a fixed port (DHCP replies to 68, RIP to 520). Ports < 1024 need root or
CAP_NET_BIND_SERVICE; when the port cannot be bound the probe falls back to an ephemeral port, so
gate on `resp.local_port == 68` if the feed needs to know. Probes of one noctis process using the same `source_port` take turns (up to 60 s of waiting); a port held by another program makes the probe fall back. The value is a literal number, not a template; replies from the target IP on any port are accepted.

### `snmp_get` — result fields (SNMP v2c)
```
resp.responded     bool
resp.community     string | null   ← community string that answered
resp.version       string
resp.varbinds      [ {oid, value} ]
```

### `ssh_exec` — result fields
```
resp.connected     bool
resp.authenticated bool
resp.auth_user     string | null   ← credential that authenticated
resp.exec_output   string | null   ← command stdout, when a command ran
resp.exit_status   int | null
resp.auth_methods  [string]
```
`timeout_secs` bounds the exchange of `ssh_check` / `ssh_exec` after the TCP connect
(handshake, authentication, command output): past it the socket is shut down and the step
fails, unless the command already printed something, which is kept. Each output stream is
cut at 1 MiB.

### `tls_check` — result fields
```
resp.connected         bool
resp.protocol_version  string | null  ← e.g. "TLSv1_2" (rustls Debug form)
resp.cipher_suite      string | null
resp.cert_valid        bool
resp.cert_subject      string | null  (also cert_issuer, cert_expiry)
resp.cert_sans         [string]
resp.cert_sha1         string | null  ← SHA-1 of the leaf certificate (DER), lowercase hex, no colons
```

### `tcp_syn` — result fields (raw SYN half-open; needs CAP_NET_RAW, **not run in CI**)
```
resp.state     string          ← "open" | "closed" | "filtered"
resp.flags     string | null
resp.src_port  int
resp.options_hex string | null ← TCP options of the reply as hex (null when no reply), e.g. "020405b40101040201030305"
resp.ip_id     int | null      ← IP identification number of the reply's IP header (null when no reply)
resp.ttl       int | null      ← IP TTL of the reply
```
`window: <u16>` on the step sets the SYN's TCP window (default 64240); the SYN carries no options.

### `tcp_syn_ttl` — result fields (TTL-limited SYN sweep, **needs CAP_NET_RAW, not run in CI**)
`ttl_min` (default 1) / `ttl_max` (default 30, clamped to 64) / `timeout_ms` (default 3000, reply collection after the last SYN).
```
resp.state     string          ← "ok" | "unprivileged" | "error" (on_failure unless "ok")
resp.hops      [ {ttl, icmp_src, inner_dst} ]  ← one per ICMP time-exceeded quoting our SYN, sorted by ttl
```
`inner_dst` is the destination quoted in the ICMP payload: it differs from the scanned host when a router rewrites addresses (PAT/NAT).

### `http_crawl` — the scan's web crawl (#7253)
`action: http_crawl` + `port: "{{port}}"` + `store_as: crawl`. One crawl per origin and scan
(`src/crawl/`, cached in the `Runner`), started by the first feed that asks; the others wait
for it. GET only, same scheme/host/port, links + frames + redirects + `robots.txt` +
`sitemap.xml` seeds, forms recorded never submitted, no JS, static files recorded not fetched,
state-changing paths (`logout`, `delete`…) skipped. Limits come from the request's `crawl:`
(defaults depth 3, 150 pages, 60 s, 4 in flight; `enabled: false` sends nothing). `on_success`
when a page answered. Page bodies only with `bodies: true` on the step (else `null`). Hostile-site
caps: URLs > 2 KiB ignored, 16 dir levels, 1000 dirs/endpoints/assets, 500 links per page,
values cut at 256 B; robots.txt / sitemap fetches are bounded by the time budget, not counted in
`max_pages`. No legacy-TLS (TLS 1.0 / static RSA) fallback yet. Rhai's string limit (8 MiB)
covers a result with 2 MiB of bodies. Read it with `loop: over_expr:` (see `docs/writing-feeds.md`):
```
crawl.pages      [ {path, status, content_type, depth, body, location} ]  ← body ≤ 32 KiB (bodies: true), null past 2 MiB total
crawl.endpoints  [ {path, method, params, source} ]   ← params: name → value; source "link" | "form"
crawl.dirs       [ {path, status} ]                   ← status null when not requested
crawl.assets     [ path ]   crawl.external [ url ]   crawl.complete bool   crawl.enabled bool   crawl.errors int
```
Unit tests (`src/crawl/tests.rs`) run it against a local axum site, end to end through the runner.

### Detectors (`tests/detectors/`)
A detector is an ordinary YAML test with `gates: [tag, …]` (`src/engine/gate.rs`). When the
request lists it in `detectors`, it runs once per port and the tests carrying one of those tags
are skipped where it reports no finding (its findings are never part of the results). So a test
carries a gated tag only when it cannot find anything without that product. Anything
about a product belongs in the detector file, not in the engine. A detector must report a
finding when it cannot tell (no reply, 5xx, 429…).

### `sleep` — pause between steps
`action: sleep` with `duration_ms: <n>` (async in the runner, capped at 60000). No stored result.
Use it for write-then-read propagation gaps. (`var_name`/`var_value` belong to `set_var`, not here.)

### Expression builtins (callable from `script` / `condition:`)
- **string / regex / byte**: `ereg`, `eregmatch`, `egrep`, `ereg_replace`, `substr`, `strlen`,
  `strstr`, `stridx`, `str_replace`, `hexstr`, `hex`, `ord`, `split`, `tolower`, `toupper`,
  `chomp`, `crap`, `int`
- **crypto / encoding**: `md5`, `sha1`, `sha256`, `sha512`, `hmac_sha256`, `base64_encode`,
  `base64_decode`, `base64_encode_hex` (base64 of the raw bytes a hex string decodes to — for
  binary payloads such as serialized Java objects, built with `hexstr`/`p16be`),
  `hmac_sha1_hex(key_hex, msg_hex)` (HMAC-SHA1 over raw bytes given as hex, MAC as hex — for
  binary key exchanges such as IPMI RAKP, see `tests/vulnerabilities/ipmi/ipmi-default-credentials.yaml`),
  `md5_hex` / `sha1_hex` (digest of the raw bytes a hex string decodes to), `rc4_hex(key_hex, data_hex, skip)`
  (RC4 with the first `skip` keystream bytes discarded — one stream over several packets) and
  `rsa_public_le_hex(msg_hex, exp_hex, mod_hex)` (raw RSA m^e mod n, little-endian operands/result padded to
  the modulus) — RDP Standard Security, see `tests/vulnerabilities/bluekeep/CVE-2019-0708.yaml`.
  Hand-driven TLS 1.2 (static-RSA suites, over `tcp_open`/`tcp_send`): `aes128_cbc_encrypt_hex(key_hex, iv_hex, data_hex)`
  (AES-128-CBC, no padding added — the feed pads, data a multiple of 16 bytes),
  `rsa_pkcs1_encrypt_hex(msg_hex, exp_hex, mod_hex)` (RSA PKCS#1 v1.5 encryption, big-endian, random padding —
  the ClientKeyExchange) and `tls12_prf_hex(secret_hex, label, seed_hex, len)` (RFC 5246 P_SHA256, hex out),
  `scram_sha256_proof(password, client_first_bare, server_first, client_final_without_proof)` (base64 SCRAM-SHA-256 client proof, PostgreSQL's default password authentication),
  `aes256_cbc_decrypt_hex(key_hex, iv_hex, data_hex)` (AES-256-CBC decryption, no padding removed — replies of a device protocol with a fixed key, Siklu rfpiped),
  and `des_ecb_encrypt_hex(key_hex, data_hex)` (single DES, ECB, no padding, 8-byte key, data a multiple of 8 bytes — the RFB "VNC Authentication" challenge; the feed reverses each password byte's bits first)
- **binary pack / unpack**: pack `p8`/`p16be`/`p16le`/`p32be`/`p32le`/`p64be`/`p64le`, unpack
  `u8`/`u16be`/`u16le`/`u32be`/`u32le`/`u64be`/`u64le`, plus `rand_int`, `rand_str`, `rand_hex`, and `unixtime()` (current epoch seconds)
- **distribution backports**: `distro_backport(banner, fixes)` — every test that compares an OpenSSH, Exim, ProFTPD, Apache, BIND, PHP or Samba banner
  version must call it (`task feeds-check`), because Debian / Ubuntu ship fixes under the old upstream version.
  `fixes` is `"<deb|ubuntu> <upstream> <first fixed revision or *>; …"`, filled from the Debian security tracker
  and the Ubuntu CVE tracker. Returns `"upstream"` or `"unfixed"` (report) / `"fixed"` or `"unknown"` (don't).
  For PHP, pass a string that starts with the `PHP/x.y.z-revision` token, then the `Server` value.
  MySQL / MariaDB version tests with a distribution fix pass `"MySQL/" + version` from the greeting
- **WordPress asset versions**: `wp_hide_core_version(page)` — WordPress appends its own version as `?ver=` to an asset
  enqueued without one. A test that reads a plugin or theme version from an asset URL passes the page through this first:
  plugin / theme assets carrying the core version (generator meta or core assets) come back with `wpcore=1` instead of `ver=`
- **query building**: `url_encode(s)` (RFC 3986 unreserved kept, every other byte `%XX`) and
  `with_param(params_map, name, value)` (encoded `a=1&b=2` query from a name → value map with
  `name` set to `value`, names sorted, an array value repeats the name; any value type)

### `loop:` — `over`, `over_expr`, `count`
A step with `loop:` runs together with every following step that has no `loop:` (up to a
`wait_oob`) once per item, the item in scope under `var`. `over:` is a fixed list, `count:` N
iterations, `over_expr:` Rhai code (never templated, linted like `condition:`) evaluated when the
loop starts whose array value is iterated — a list a previous step stored, built with
`with_param` for parameter injection. Exactly one of the three (`task feeds-check`). `()` and a
variable that was never stored (its step failed — a `condition:` can't guard this, it runs per
item) iterate nothing; any other non-array value or error aborts the test; more than 10,000
items are truncated with a warning (the builder gets a 5M-operation Rhai budget to get there).

A `script` step has 1M Rhai operations and 10 s, `over_expr:` 5M, a `condition:` 100,000. A
script past either limit aborts the test with a `test error` warning naming the feed and step.
Scripts run synchronously on the scan's worker threads: keep loops linear.

## Test infrastructure (infra/)

### Adding a new vulnerability

`<id>` below = the CVE ID when the vulnerability maps to exactly one CVE (the common case),
or a descriptive kebab-case slug when it maps to zero CVEs (misconfiguration/heuristic check)
or to a chain tracked by several CVE IDs (e.g. `ivanti-connect-secure-auth-bypass-rce`).

`<product>` = the **product** the vulnerability affects — one directory per product,
shared by all of its vulnerabilities, never one per CVE, per bug class or per mock. E.g.
every Confluence CVE lives in `confluence/` (not `confluence-ssti/`), every Ivanti Connect
Secure CVE in `ivanti-ics/`, every Apache httpd CVE in `apache-httpd/`. **Run
`ls tests/vulnerabilities/` first and reuse the existing directory** when the product is
already there. Only distinct products of the same vendor get distinct directories
(`ivanti-ics` / `ivanti-epmm` / `ivanti-csa`, `sonicwall-sma` / `sonicwall-sma1000`).
Feeds with no dedicated mock (misconfiguration checks) use `<product>` = `general`.

The feed directory and the mock directory are independent: a product directory may hold
feeds backed by several mocks (`bigip/` uses `bigip-mock`, `bigip-22986-mock`,
`bigip-46747-mock`). **Before creating a mock, check `infra/docker/MOCKS.md`** — if a mock
for this product already exists, decide deliberately whether to reuse it (extend, never
overwrite existing endpoints — see the shared-mock warning below) or give your CVE its own
dedicated mock directory (`<product>-<cve-number>-mock`) instead.

1. **Feed**: `tests/vulnerabilities/<product>/<id>.yaml` with a stable UUID v4 uid and
   `cves: []` set to the matching 0, 1, or N CVE IDs. After adding or editing it, run
   `task feeds-check -- --write` and commit the updated `.feed-shas.json` lockfile —
   CI fails otherwise.
2. **Inventory**: `infra/inventories/<product>/<id>/hosts.yml`
   - Four hosts minimum: `<id>_vuln`, `<id>_vuln_https`, `<id>_patched`, `<id>_patched_https`
   - Required fields: `target_host`, `target_service`, `container_name`, `docker_image`, `expected_result`
   - HTTPS hosts: add `container_port: 443` and `target_service: https`
   - UDP-only mocks (DNS, NTP, SNMP, memcached-udp): add `target_protocol: udp` — the role then
     picks a free UDP port, publishes `-p 127.0.0.1:port:container_port/udp`, waits on the container instead
     of a TCP `wait_for`, and sends `"protocol": "udp"` in the scan request
   - Optional `container_env: {VAR: value}` — passed as `-e` to the container. Use it to run
     one mock in another mode instead of creating a second mock directory (see
     `infra/inventories/axis2/CVE-2010-0219/hosts.yml`, `AXIS2_MODE: vuln_redirect`)
   - Optional `container_extra_ports: [6200]` — extra container TCP ports published 1:1 on
     `127.0.0.1:<same port>`, for a feed that must reach a hardcoded secondary port (the
     vsftpd backdoor shell on 6200). Fixed host ports collide, so set `serial: 1` in that
     playbook (see `infra/playbooks/10-vsftpd-CVE-2011-2523.yml`).
     `container_extra_udp_ports: [32771]` does the same for UDP (an RPC port that rpcbind
     returns over UDP — `infra/inventories/solaris/CVE-1999-0008/hosts.yml`)
   - Optional `extra_services: [{service: snmp, protocol: udp, container_port: 161}]` — extra
     container ports, each published on its own free host port and added to the scan
     request's `services`, for a feed that reaches a second service through `service_ports`
     (`infra/inventories/zte-zxv10/CVE-2014-0329/hosts.yml`)
   - Optional `noctis_credentials: {username: …, password: …}` (or `token:`) — for a feed
     with `requires_credentials: true`; the role adds `credentials` to POST /scans and
     `no_log`s the submit tasks
   - **No `target_port`** — port is allocated dynamically
   - On every vuln host set `expected_qod` (highest QoD branch the mock exercises) and
     `expected_min_confidence` (`confidence_base + highest_delta - 0.05`). These are asserted
     by the role to prove the right detection branch fired.
3. **OOB**: if the feed uses `wait_oob`, the OOB steps are guarded by `condition: "oob_enabled"`
   and do **not** fire on the standard 4 hosts (OOB disabled by default). Add two extra hosts
   to exercise the OOB path:
   ```yaml
   <product>_vuln_oob:
     ...same image as vuln...
     noctis_use_oob: true
     expected_result: vulnerable
     expected_qod: 97
     expected_min_confidence: 0.90

   <product>_patched_oob:
     ...same image as patched...
     noctis_use_oob: true
     expected_result: clean   # patched mock must NOT call back
   ```
   The role routes OOB hosts to server B (port 8081) and injects `oob.host` / `oob.port`
   automatically. Also correct the standard 4 hosts' `expected_qod` to the non-OOB max QoD
   (e.g., 75 for response analysis) since OOB steps won't fire there.
4. **Docker images**: `infra/docker/<product-name>/Dockerfile.vuln` + `Dockerfile.patched`
   - All mocks serve HTTP:80 **and** HTTPS:443 (self-signed cert generated at build time via openssl)
   - Python mocks: `FROM noctis/py-mock-base:latest` + `serve(Handler, HTTPServer)` from `mocklib` (template below)
   - Apache/php images: `a2enmod ssl` or `LoadModule ssl_module` + `SSLSessionCache none` + `Mutex file:` (shmcb fails in rootless Podman)
   - EOL base images (e.g. httpd:2.4.49 on Debian Buster): patch apt sources to `archive.debian.org` before installing openssl
   - **If reusing an existing mock directory** (per `infra/docker/MOCKS.md`): only *add*
     new `elif`-branches for your endpoint. Never change an existing endpoint's status
     code, body format, or the exact fields another feed's `match`/`pattern:` depends on
     — this has broken two already-merged CVEs before. Run `task mocks-manifest` after,
     then `task test ID=<other-id>` for every other consumer listed for that mock.
5. **Playbook**: `infra/playbooks/10-<product>-<id>.yml` (copy an existing one — prefix
   `10-` is mandatory; `task test-all` discovers playbooks from `infra/inventories/*/*/`
   directories, not by filename glob). Set `expected_cves: []` (matching the feed's
   `cves:`) alongside the display `cve_id`/`feed_path` vars.
6. **Bake target**: run `task bake-gen` and commit the regenerated `infra/bake/mocks.hcl`.
   Never edit it by hand; on a merge conflict in it, just regenerate.

### Python mock template (copy from `infra/docker/mirth-connect-mock/server.py`)

All Python mocks follow this exact structure — copy it, do not invent a new one:

```python
#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

VULN_MODE = os.environ.get("MYPRODUCT_MODE", "patched") == "vuln"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VULN_MODE and self.path == "/vulnerable-endpoint":
            self._send(200, "NOCTIS_MYPRODUCT_CONFIRMED")
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()

if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
```

Dockerfile.vuln (same pattern for all Python mocks — python, openssl, the self-signed
cert in `/certs`, `mocklib.py`, `EXPOSE 80 443` and the `CMD` all come from the base image
`infra/docker/_base/python-mock/`, which `task build` builds first):
```dockerfile
FROM noctis/py-mock-base:latest
COPY server.py /app/server.py
ENV MYPRODUCT_MODE=vuln
```

Dockerfile.patched: identical but `ENV MYPRODUCT_MODE=patched`.

### Adding a new mock image

Create `infra/docker/<product-name>/Dockerfile.vuln` and `Dockerfile.patched`.
`task build` auto-discovers every directory under `infra/docker/` that contains a
`Dockerfile.vuln` and builds both variants with `podman build`:

```
noctis/<dirname>:vuln     ← from Dockerfile.vuln
noctis/<dirname>:patched  ← from Dockerfile.patched
```

No registration needed — the directory name is the image name. Run `task bake-gen` so
`infra/bake/mocks.hcl` lists it too. Directories starting with `_` (e.g. `_base/`) are
shared build inputs, not mocks.

### Reference feeds to copy from

| Pattern | Best example |
|---------|-------------|
| HTTP path traversal (tcp_connect) | `tests/vulnerabilities/pulse-secure/CVE-2019-11510.yaml` |
| HTTP header injection | `tests/vulnerabilities/shellshock/CVE-2014-6271.yaml` |
| HTTP auth bypass (http_request) | `tests/vulnerabilities/bigip/CVE-2022-1388.yaml` |
| SSH banner version check | `tests/vulnerabilities/regresshion/CVE-2024-6387.yaml` |
| Version via endpoint + OOB | `tests/vulnerabilities/log4shell/CVE-2021-44228.yaml` |
| OGNL/template injection | `tests/vulnerabilities/confluence/CVE-2022-26134.yaml` |
| Multi-step, first half of a 2-CVE chain (`cves: [CVE-2023-46805]`) | `tests/vulnerabilities/ivanti-ics/CVE-2023-46805.yaml` |
| 0-CVE check, loop over a static list (`cves: []`, `category:`) | `tests/vulnerabilities/general/exposed-paths.yaml` |
| 0-CVE check, ssh_check + match | `tests/vulnerabilities/general/ssh-weak-auth.yaml` |
| 0-CVE check, tls_check | `tests/vulnerabilities/general/tls-weak-config.yaml` |
| Binary protocol: `send_hex` frame + `script` parsing `response_hex` into a map (SMB2 NEGOTIATE) | `tests/vulnerabilities/general/smb-signing-not-required.yaml` |
| Authenticated feed (`requires_credentials` + login, capture cookie, exec) | `tests/vulnerabilities/wing-ftp/CVE-2015-4107.yaml` |

### Dynamic port allocation
Mock ports are published on `127.0.0.1` only (`-p 127.0.0.1:<port>:<container_port>/<proto>`),
never on all interfaces — the noctis test servers run with `--network host`, so they still reach them.
The `common_docker` role finds a free port via Python before each test:
```python
import socket; s=socket.socket(); s.bind(('',0)); print(s.getsockname()[1]); s.close()
```
Never hardcode `target_port` in an inventory.

### Variable paths in the role
- `playbook_dir` = `infra/playbooks/` (not `infra/`)
- `noctis_feeds_dir` = `/feeds` — the container-internal mount point (host `tests/` is mounted at `/feeds` by `01-start-servers.yml`)

## Feed authoring tooling

`schemas/feed.schema.json` — JSON Schema draft-07 for YAML feeds. Provides validation and autocomplete via the Red Hat YAML extension for `tests/vulnerabilities/*.yaml`.

CLI validation:
```sh
npx ajv-cli validate -s schemas/feed.schema.json -d "tests/vulnerabilities/*/*.yaml" --spec=draft7 --allow-union-types
```

## Known pitfalls

- **`resp.data` does not exist** — the field is called `resp.banner` on `TcpResult`
- **No invented parameter** — `task feeds-check` fails on a feed key, a step field its action does not read
  (`send:` on `http_request`, `timeout_secs:` on `wait_oob`), a variable nothing sets, or a field a stored result
  does not have. A new step field goes in `STEP_PARAMS` of `scripts/check_feeds.py`.
- **`port: "{{port}}"` in steps** is an `Option<String>` (not `u16`) — intentional for templates
- **`playbook_dir` in roles** points to `infra/playbooks/`, not `infra/` — always go up two levels (`../../`)
- **Port conflict** — never leave a manual test container running before calling `task test`
- **HTTP Content-Length** — count exact bytes in the body, not characters
- **Local Podman image** — prefix `noctis/` in `docker_image` so the pull is skipped (condition `not docker_image.startswith('noctis/')`)
- **`SSLSessionCache shmcb`** — crashes in rootless Podman (`Invalid argument: Couldn't set permissions on ssl-cache mutex`). Use `SSLSessionCache none` + `Mutex file:/path ssl-cache` instead
- **Debian Buster EOL** (httpd:2.4.49) — `apt-get update` fails. Prefix with: `sed -i 's|deb.debian.org|archive.debian.org|g; s|security.debian.org|archive.debian.org|g; /buster-updates/d' /etc/apt/sources.list`
- **`rustls` CryptoProvider** — `ClientConfig::builder().dangerous()` panics unless the provider is set. `ClientConfig::builder()` panics too (rustls has both ring and aws-lc-rs, no process default). Always use `ClientConfig::builder_with_provider(crate::checks::tcp::crypto_provider())`
- **Condition on undefined Rhai var** — accessing an undefined variable in a condition throws, `unwrap_or(false)` silently skips the step. Initialise with `action: set_var` before use
- **`maven_resp_status`** does not exist — use `maven_resp.status` (dot notation into the stored result). A stored result is in scope under its `store_as` name only; `task feeds-check` fails on any `<store_as>_<field>` in a `condition:` / `code:` / `source:`
- **`http_request` without `port:`** — if `port:` is omitted the engine defaults to 80/443, ignoring the dynamically allocated test port. Always set `port: "{{port}}"` on every `http_request` step. Without it the request hits port 80/443 (which isn't listening in tests), the HTTP call silently fails, `store_as` is never set, and downstream match steps see the raw `{{resp.body}}` template string — producing 0 findings with no error (or, for a `negate: true` match, a false positive — see below).
- **`http_request` needs `tls_insecure: true` on https-capable feeds** — the step verifies the certificate by default, so against a self-signed / private-CA HTTPS target it fails silently and the feed reports nothing (#2955, #6424). `task feeds-check` rejects a step without `tls_insecure` in a feed whose `services` include `https` (or is empty); an explicit `tls_insecure: false` opts out.
- **`evidence:` in `on_match.finding`** must be a string template, not a YAML list. The engine field is `Option<String>`. A YAML sequence causes serde deserialization to fail silently, dropping the finding. Use: `evidence: "label: {{resp.body}}"`. The correct QoD field name is `qod:` (not `quality_of_detection:`).
- **Debian Bullseye EOL** (httpd:2.4.51, python images using bullseye) — `bullseye-security` does not exist at `archive.debian.org`. Drop the security repo entirely: replace `/etc/apt/sources.list` with `echo "deb http://archive.debian.org/debian bullseye main" > /etc/apt/sources.list`.
- **`action: set_var` uses `var_name:` / `var_value:` fields, NOT a `vars:` map** — using `vars:` silently drops the step (unknown field ignored by serde), `var_name` is None, `run_set_var` returns `MissingField`, the scan runner swallows the error as `vec![]` findings. Always write `var_name: foo` / `var_value: false` on separate lines.
- **`stridx` returns a byte offset** — cut with `substr(s, at)`, never `s.sub_string(at)`, which
  counts characters: non-ASCII text before the cut moves it down and skips content (#10404).
  `task feeds-check` rejects the direct forms (`sub_string(stridx(…))`, or a variable assigned from
  `stridx`); it does not follow an offset through further arithmetic.
- **Regex builtins take the pattern first** — `egrep(pattern, string)`, `ereg(pattern, string)`, `eregmatch(pattern, string)`, `ereg_replace(pattern, replace, string)`. A swapped `egrep(out, "login:")` uses the reply as the regex and silently returns `""`, so the branch is dead; `task feeds-check` rejects a call whose subject is a bare string literal while its pattern holds none (#2060).
- **`negate: true` match (or a finding under `on_failure:`) needs a `condition:`** — when the step that stores its `source:` failed (port closed, timeout, TLS error), the source resolves to its literal `{{probe.headers}}` text, which "lacks" the pattern too, so the finding fires against a target that never answered (#1220). Guard every negated match with a condition proving the source exists, e.g. `condition: "probe.status >= 200 && probe.status < 400"`; `task feeds-check` rejects an unguarded one.
- **`&&` in Rhai conditions works and short-circuits** — `cond_a == true && resp.status == 200` is safe even if `resp` is undefined: if `cond_a` is false, `resp.status` is never evaluated.
- **Authenticated feeds** — set `requires_credentials: true` when the whole feed needs a
  login (it is then skipped, no task, when the request has no `credentials`); for a feed
  with an optional authenticated branch, guard those steps with `condition: "cred_enabled"`
  instead. Only `cred_enabled` is always defined — `{{cred_password}}` in a strict field
  (path/body/send…) errors when the request had no password. Password/token values (literal, lowercase hex,
  percent-encoded, and the Basic-auth base64 of `user:pass`) are replaced by `<redacted>` in every finding
  field, engine log line and step error; other encodings are not recognised, so never put credentials or
  derived values in `evidence:`. Only the values a template substitutes are redacted, never the feed's own
  words, and a secret under 8 bytes (`admin`) is masked only as a whole token (`administrator` stays). In an inventory, pass them with `noctis_credentials: {username: …,
  password: …}` on the host — the `common_docker` role adds `credentials` to POST /scans and
  `no_log`s those tasks.
- **`cves: []` empty is valid and normal** — don't invent a placeholder CVE ID for a misconfiguration/heuristic check. `category:` is the classifier for 0-CVE feeds, not `cves`.
- **`ScanFilters.exclude_cve` matches on overlap, not equality** — a test is excluded if *any* entry in its `cves:` list appears in the exclusion list, so excluding one CVE of a multi-CVE chain feed excludes the whole feed.
- **Shared mocks silently break other CVEs** — `infra/docker/<product>-mock/` is sometimes reused by more than one CVE (check `infra/docker/MOCKS.md`). Overwriting an existing endpoint/response format instead of adding a new branch breaks the *other* CVE's test without any error appearing in your own — it only surfaces if that CVE happens to be re-run (e.g. in `task test-all`). Always add, never replace; re-test every other consumer listed in `MOCKS.md`.
- **`includes:` paths are relative to the including feed file**, not to `tests/` — a feed in
  `tests/vulnerabilities/<product>/` reaches `tests/common/` with `../../common/<file>.yaml`. A missing
  include makes the engine skip the *whole* feed with only a log warning; `task feeds-check` now
  fails on any include that doesn't resolve.
- **`task feeds-check` fails on a feed you edited** — that's by design: any content change to a file already in `tests/vulnerabilities/.feed-shas.json` must be accompanied by `task feeds-check -- --write` in the same commit, so an unreviewed/accidental edit to an existing feed shows up in the diff instead of silently merging.
- **Templates only work in templated fields** — `{{var}}` is resolved in `path`, `method`,
  `headers`, `body`, `send`, `send_hex`, `port`, `evidence`… but `id`, `action`, `store_as`,
  `source`, `pattern`, `var_name`, `handle`, `line_ending` and `condition` are read literally. `task feeds-check`
  rejects a template in those fields (`method:` used to be literal too, so
  `tests/common/http_base.yaml`'s `method: "{{http_method}}"` went out verbatim and every feed
  including it silently lost its `probe` step). A `condition:` is Rhai with every variable
  already in scope: write `stridx(resp.banner, expected) >= 0`, never `"{{expected}}"` —
  splicing a value into the source would let a target-controlled one rewrite the expression (#2409).
