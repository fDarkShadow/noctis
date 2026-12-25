use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use super::severity::Severity;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Step {
    pub id: String,

    /// Action type: http_request | tcp_connect | tls_check | ssh_check |
    ///              match | script | wait_oob | set_var
    pub action: String,

    /// Rhai expression — step is skipped if it evaluates to false
    #[serde(default)]
    pub condition: Option<String>,

    #[serde(rename = "loop", default)]
    pub loop_cfg: Option<LoopConfig>,

    #[serde(default)]
    pub store_as: Option<String>,

    #[serde(default)]
    pub on_success: Option<StepOutcome>,
    #[serde(default)]
    pub on_failure: Option<StepOutcome>,
    #[serde(default)]
    pub on_match: Option<StepOutcome>,

    // ── HTTP ──────────────────────────────────────────────────────────────
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: Option<IndexMap<String, String>>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub follow_redirects: Option<bool>,
    #[serde(default)]
    pub tls_insecure: bool,
    /// `"1.1"` (default) or `"2"`. `"2"` speaks HTTP/2 only: ALPN `h2` over TLS,
    /// prior knowledge over cleartext. `http_request` only.
    #[serde(default)]
    pub http_version: Option<String>,
    /// `http_crawl` only: keep the page bodies (`crawl.pages[].body`) in the stored
    /// result. Off by default: bodies weigh up to 2 MiB, copied into every expression.
    #[serde(default)]
    pub bodies: bool,

    // ── TCP / SSH ─────────────────────────────────────────────────────────
    // String pour permettre les templates : port: "{{port}}"
    #[serde(default)]
    pub port: Option<String>,
    #[serde(default)]
    pub send: Option<String>,
    /// Binary payload as a hex string. For `udp_probe` it is the datagram and
    /// takes precedence over `send`; for `tcp_dialogue` it is a raw frame sent
    /// verbatim (binary mode) instead of `commands`.
    #[serde(default)]
    pub send_hex: Option<String>,
    #[serde(default)]
    pub auth_methods: Vec<String>,

    // ── ssh_exec ──────────────────────────────────────────────────────────
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// Explicit credential list to try, each "user:password"; first success wins.
    #[serde(default)]
    pub credentials: Vec<String>,
    /// Command to run once a credential authenticates (stdout/stderr captured).
    #[serde(default)]
    pub command: Option<String>,

    // ── tcp_dialogue ──────────────────────────────────────────────────────
    /// Commands sent in order, each followed by a reply read (line protocols).
    #[serde(default)]
    pub commands: Vec<String>,
    /// Read the server greeting before sending commands (default true).
    #[serde(default)]
    pub read_banner: Option<bool>,
    /// Wrap the connection in TLS (FTPS/SMTPS/IMAPS); default false.
    #[serde(default)]
    pub tls: Option<bool>,
    /// Line terminator appended to each command (default "\r\n").
    #[serde(default)]
    pub line_ending: Option<String>,

    // ── tcp_open / tcp_send / tcp_starttls / tcp_close (persistent socket) ───────────────
    /// Name of the persistent connection this step opens / uses / closes.
    /// Lets a feed keep several sockets open at once; defaults to `"sock"`.
    #[serde(default)]
    pub handle: Option<String>,
    /// `tcp_send`: end the reply read as soon as this length-prefixed frame is
    /// complete, instead of waiting for the idle gap.
    #[serde(default)]
    pub reply_framing: Option<crate::checks::raw_socket::ReplyFraming>,
    /// `tcp_open`: bind the local end to a reserved source port (512–1023)
    /// before connecting, as BSD r-services (rsh/rlogin/rexec) and some RPC
    /// daemons require. Needs root or CAP_NET_BIND_SERVICE; without it the
    /// socket falls back to an ephemeral port (see `local_port` in the result).
    #[serde(default)]
    pub reserved_source_port: Option<bool>,
    /// `udp_probe`: bind the local socket to this UDP source port before
    /// sending, for services that only answer a client on a fixed port (DHCP
    /// replies to client port 68, RIP to 520). Ports < 1024 need root or
    /// CAP_NET_BIND_SERVICE; when the port cannot be bound the probe falls
    /// back to an ephemeral port (see `local_port` in the result).
    #[serde(default)]
    pub source_port: Option<u16>,
    /// `tcp_syn`: TCP window advertised in the SYN (default 64240). Some stacks
    /// shape their SYN-ACK options after the window of the SYN they answer.
    #[serde(default)]
    pub window: Option<u16>,
    /// `tcp_syn_ttl`: first / last IP TTL of the sweep (defaults 1 and 30, max 64).
    #[serde(default)]
    pub ttl_min: Option<u8>,
    #[serde(default)]
    pub ttl_max: Option<u8>,
    /// `tcp_syn_ttl`: how long to collect ICMP time-exceeded replies after the
    /// last SYN, in milliseconds (default 3000).
    #[serde(default)]
    pub timeout_ms: Option<u64>,

    /// `sleep` action: how long to pause, in milliseconds (capped in the runner).
    /// Lets a feed wait between steps (e.g. a write-then-read propagation gap).
    #[serde(default)]
    pub duration_ms: Option<u64>,

    // ── snmp_get (v2c) ────────────────────────────────────────────────────
    #[serde(default)]
    pub community: Option<String>,
    /// Explicit community list to try, first that responds wins.
    #[serde(default)]
    pub communities: Vec<String>,
    /// OIDs to GET (default sysDescr).
    #[serde(default)]
    pub oids: Vec<String>,

    // ── Match ─────────────────────────────────────────────────────────────
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub negate: bool,
    #[serde(default)]
    pub case_insensitive: bool,

    // ── Script ────────────────────────────────────────────────────────────
    #[serde(default)]
    pub code: Option<String>,

    // ── wait_oob ──────────────────────────────────────────────────────────
    #[serde(default = "default_oob_timeout")]
    pub oob_timeout_secs: u64,

    // ── set_var ───────────────────────────────────────────────────────────
    #[serde(default)]
    pub var_name: Option<String>,
    #[serde(default)]
    pub var_value: Option<serde_json::Value>,

    // ── Common ────────────────────────────────────────────────────────────
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn default_timeout() -> u64 {
    10
}
fn default_oob_timeout() -> u64 {
    15
}

// ── Loop ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LoopConfig {
    #[serde(default)]
    pub over: Option<Vec<serde_json::Value>>,
    /// Rhai code evaluated against the test's variables when the loop starts; its value
    /// (an array) is the list to iterate. Lets a feed loop over a stored result, e.g.
    /// `crawl.endpoints.filter(|e| e.params.len() > 0)`. Never `{{…}}`-interpolated.
    #[serde(default)]
    pub over_expr: Option<String>,
    #[serde(default)]
    pub count: Option<u64>,
    pub var: String,
}

// ── Step outcome ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StepOutcome {
    #[serde(default)]
    pub finding: Option<FindingSpec>,
    #[serde(default)]
    pub set_vars: Option<IndexMap<String, serde_json::Value>>,
    #[serde(default)]
    pub stop: bool,
    #[serde(default)]
    pub condition: Option<String>,
}

// ── Finding spec ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FindingSpec {
    /// Overrides the feed-level `cves` list for this specific finding. `None` inherits.
    #[serde(default)]
    pub cves: Option<Vec<String>>,
    #[serde(default)]
    pub cvss: Option<f32>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(default)]
    pub confidence_delta: f32,
    #[serde(default)]
    pub severity: Option<Severity>,
    #[serde(default)]
    pub evidence: Option<String>,
    #[serde(default = "crate::model::finding::qod::default")]
    pub qod: u8,
}
