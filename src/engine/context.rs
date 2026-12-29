use std::collections::HashMap;
use std::sync::Arc;

use serde_json::Value;

use crate::checks::raw_socket::Conn;
use crate::model::finding::Finding;
use crate::oob::OobServer;
use crate::scan::request::{Credentials, DiscoveredService};

/// Placeholder substituted for a credential secret in findings and logs.
pub const REDACTED: &str = "<redacted>";

/// Secrets shorter than this (in bytes) are redacted only as whole tokens.
/// See [`Context::redact`].
pub const SHORT_SECRET_LEN: usize = 8;

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// For a short raw secret matched at `start`, no word character may touch an edge
/// of the match that is itself a word character (the `\b` rule). Long secrets
/// always pass.
fn boundary_ok(s: &str, start: usize, secret: &str) -> bool {
    if secret.len() >= SHORT_SECRET_LEN {
        return true;
    }
    let end = start + secret.len();
    let head_ok = !secret.chars().next().is_some_and(is_word_char)
        || !s[..start].chars().next_back().is_some_and(is_word_char);
    let tail_ok = !secret.chars().next_back().is_some_and(is_word_char)
        || !s[end..].chars().next().is_some_and(is_word_char);
    head_ok && tail_ok
}

/// Execution context for a single test run.
///
/// Variables are a flat JSON map:
///   - Scalars:  `vars["timeout"] = 5`
///   - Nested:   `vars["response"] = {"status": 200, "body": "..."}`
///
/// Template access `{{response.status}}` resolves via dot-traversal.
pub struct Context {
    pub target_host: String,
    pub target_port: Option<u16>,

    /// All variables (static + dynamic from steps)
    pub vars: HashMap<String, Value>,

    /// Accumulated findings from this test run
    pub findings: Vec<Finding>,

    /// Test-scoped OOB token (auto-generated, available as `{{oob_token}}`)
    pub oob_token: String,

    /// Shared OOB server (None if OOB disabled)
    pub oob_server: Option<Arc<OobServer>>,

    /// Live TCP/TLS connections kept open across steps, keyed by handle name.
    /// Populated by `tcp_open`, written/read by `tcp_send`, replaced by its TLS
    /// form by `tcp_starttls` (dropped when that handshake fails), dropped by
    /// `tcp_close`. Not serialized and never exposed to the Rhai/template layer.
    pub connections: HashMap<String, Conn>,

    /// The scan's shared crawl results (`http_crawl`), one crawl per origin. `None`
    /// outside a scan: the step then crawls on its own with the default limits.
    pub crawl: Option<Arc<crate::crawl::CrawlCache>>,

    /// The scan's shared greetings, set only for a test that does nothing but
    /// read one (see [`crate::engine::greeting::only_listens`]).
    pub greetings: Option<Arc<crate::engine::greeting::GreetingCache>>,

    /// The scan's shared replies to plain GETs, unset for a test that times its
    /// requests (see [`crate::engine::shared_get`]).
    pub shared_gets: Option<Arc<crate::engine::shared_get::SharedGets>>,

    /// Set once the test has done more than plain GETs: from then on it reads
    /// for itself.
    pub acted: bool,

    /// URLs this test has requested: a second read of one goes out again.
    pub requested: std::collections::HashSet<String>,

    /// The scan's HTTP clients, shared so connections are reused.
    pub http_clients: Arc<crate::checks::http::HttpClients>,

    /// Secret values (credential password / token) scrubbed from every finding
    /// field and from logged URLs via [`Context::redact`]. Never exposed.
    secrets: Vec<String>,
    /// One alternation over `secrets` (longest first), so redaction is a single
    /// pass and a short secret can never match inside an inserted `<redacted>`.
    secret_re: Option<regex::Regex>,
    /// The raw password / token values as supplied. Only these follow the
    /// whole-token rule when short; their encodings (hex, percent, Basic
    /// base64) are always masked anywhere.
    raw_secrets: Vec<String>,
}

impl Context {
    pub fn new(
        target_host: impl Into<String>,
        target_port: Option<u16>,
        target_service: &str,
        oob_server: Option<Arc<OobServer>>,
    ) -> Self {
        let oob_token = uuid::Uuid::new_v4().to_string();
        let target_host = target_host.into();

        let scheme = match target_service {
            "https" | "ssl" => "https",
            _ => "http",
        };

        let mut vars = HashMap::new();
        vars.insert(
            "target_host".to_string(),
            Value::String(target_host.clone()),
        );
        vars.insert("scheme".to_string(), Value::String(scheme.to_string()));
        if let Some(p) = target_port {
            vars.insert("target_port".to_string(), Value::Number(p.into()));
            // "port" est le nom conventionnel dans les feeds — prend le dessus sur les vars YAML
            vars.insert("port".to_string(), Value::Number(p.into()));
        }
        vars.insert("oob_token".to_string(), Value::String(oob_token.clone()));
        vars.insert("oob_enabled".to_string(), Value::Bool(oob_server.is_some()));
        if let Some(ref srv) = oob_server {
            srv.issue(&oob_token);
            vars.insert("oob_host".to_string(), Value::String(srv.host.clone()));
            vars.insert("oob_port".to_string(), Value::Number(srv.port.into()));
            vars.insert(
                "oob_url".to_string(),
                Value::String(format!("http://{}:{}/{}", srv.host, srv.port, oob_token)),
            );
        }

        Self {
            target_host,
            target_port,
            vars,
            findings: Vec::new(),
            oob_token,
            oob_server,
            connections: HashMap::new(),
            crawl: None,
            greetings: None,
            shared_gets: None,
            acted: false,
            requested: Default::default(),
            http_clients: Arc::default(),
            secrets: Vec::new(),
            secret_re: None,
            raw_secrets: Vec::new(),
        }
    }

    /// Inject scan credentials as context vars, mirroring the OOB vars:
    /// `cred_enabled` is always set (false until credentials are injected);
    /// `cred_username` / `cred_password` / `cred_token` only for the fields supplied.
    /// Call before `seed_vars()` so a feed's `vars:` cannot shadow them.
    pub fn inject_credentials(&mut self, creds: Option<&Credentials>) {
        let Some(c) = creds else {
            self.vars
                .insert("cred_enabled".to_string(), Value::Bool(false));
            return;
        };
        self.vars
            .insert("cred_enabled".to_string(), Value::Bool(true));
        for (key, val) in [
            ("cred_username", &c.username),
            ("cred_password", &c.password),
            ("cred_token", &c.token),
        ] {
            if let Some(v) = val {
                self.vars.insert(key.to_string(), Value::String(v.clone()));
            }
        }
        self.secrets = c.secrets();
        self.raw_secrets = [&c.password, &c.token]
            .into_iter()
            .flatten()
            .filter(|v| !v.is_empty())
            .cloned()
            .collect();
        // Longest first so a secret that contains another is masked whole.
        self.secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        self.secret_re = if self.secrets.is_empty() {
            None
        } else {
            let alt = self
                .secrets
                .iter()
                .map(|s| regex::escape(s))
                .collect::<Vec<_>>()
                .join("|");
            regex::Regex::new(&alt).ok()
        };
    }

    /// Inject `service_ports`: a map from each service name of the scan request
    /// to its port (the first one listed when a name appears twice), e.g.
    /// `#{telnet: 23, snmp: 161}`. Always set (empty map without services), so a
    /// feed that runs on one service can reach another discovered one (a Telnet
    /// feed reading the device's SNMP agent) instead of hardcoding its port.
    /// Call before `seed_vars()` so a feed's `vars:` cannot shadow it.
    pub fn inject_service_ports(&mut self, services: &[DiscoveredService]) {
        let mut map = serde_json::Map::new();
        for s in services {
            map.entry(s.service.clone())
                .or_insert_with(|| Value::Number(s.port.into()));
        }
        self.vars
            .insert("service_ports".to_string(), Value::Object(map));
    }

    /// `true` when credentials with at least one secret value were injected.
    pub fn has_secrets(&self) -> bool {
        !self.secrets.is_empty()
    }

    /// Replace every credential secret (password, token and their encodings)
    /// in `s` with `<redacted>`. Applied to finding text, step errors and logged
    /// URLs so a feed that echoes a response (or templates a secret into a URL)
    /// never leaks it.
    ///
    /// A raw password / token shorter than [`SHORT_SECRET_LEN`] (a default
    /// password such as `admin`) is only masked as a whole token: not where a word character
    /// (alphanumeric or `_`) directly precedes or follows it, so `administrator`
    /// and `sysadmin` stay readable. Longer secrets, and every encoded form
    /// (hex, percent, Basic base64), are masked anywhere.
    pub fn redact(&self, s: &str) -> String {
        if self.secrets.is_empty() {
            return s.to_string();
        }
        let mut out = String::with_capacity(s.len());
        let mut last = 0;
        let mut pos = 0;
        while pos <= s.len() {
            // Next position where some secret starts (any length, unbounded).
            let start = match &self.secret_re {
                Some(re) => match re.find_at(s, pos) {
                    Some(m) => m.start(),
                    None => break,
                },
                // Regex construction cannot realistically fail on escaped
                // literals; fall back to a plain scan rather than leaking.
                None => match self
                    .secrets
                    .iter()
                    .filter_map(|sec| s[pos..].find(sec.as_str()))
                    .min()
                {
                    Some(off) => pos + off,
                    None => break,
                },
            };
            // Longest secret at `start` that passes the token-boundary rule.
            let hit = self.secrets.iter().find(|sec| {
                s[start..].starts_with(sec.as_str())
                    && (!self.raw_secrets.contains(sec) || boundary_ok(s, start, sec))
            });
            match hit {
                Some(sec) => {
                    out.push_str(&s[last..start]);
                    out.push_str(REDACTED);
                    last = start + sec.len();
                    pos = last;
                }
                None => {
                    // Skip one char (stay on a UTF-8 boundary) and search again.
                    pos = start + s[start..].chars().next().map_or(1, char::len_utf8);
                }
            }
        }
        out.push_str(&s[last..]);
        out
    }

    /// Interpolate a feed-authored template (finding title, description,
    /// remediation, evidence) and redact only the substituted values, so the
    /// feed's own words are never masked by a short password that happens to
    /// spell one of them.
    pub fn render_redacted(&self, template: &str) -> String {
        crate::expr::interpolate_lenient_mapped(template, &self.vars, |v| self.redact(v))
    }

    /// Merge YAML static vars into the context (already-set keys are kept).
    pub fn seed_vars(&mut self, yaml_vars: &indexmap::IndexMap<String, Value>) {
        for (k, v) in yaml_vars {
            self.vars.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    /// Set or update a variable.
    pub fn set(&mut self, key: impl Into<String>, value: Value) {
        self.vars.insert(key.into(), value);
    }

    pub fn add_finding(&mut self, f: Finding) {
        self.findings.push(f);
    }

    pub fn target_label(&self) -> String {
        match self.target_port {
            Some(p) => format!("{}:{}", self.target_host, p),
            None => self.target_host.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(port: u16, service: &str, protocol: &str) -> DiscoveredService {
        DiscoveredService {
            port,
            service: service.to_string(),
            protocol: protocol.to_string(),
        }
    }

    #[test]
    fn service_ports_maps_each_service_to_its_first_port() {
        let mut ctx = Context::new("127.0.0.1", Some(2323), "telnet", None);
        ctx.inject_service_ports(&[
            svc(2323, "telnet", "tcp"),
            svc(1161, "snmp", "udp"),
            svc(1162, "snmp", "udp"),
        ]);
        let script = r#"if "snmp" in service_ports { service_ports["snmp"] } else { 161 }"#;
        let v = crate::expr::eval_script(script, &mut ctx.vars, "t").unwrap();
        assert_eq!(v, serde_json::json!(1161));
        assert_eq!(ctx.vars["service_ports"]["telnet"], serde_json::json!(2323));
    }

    #[test]
    fn service_ports_is_an_empty_map_without_services() {
        let mut ctx = Context::new("127.0.0.1", Some(23), "telnet", None);
        ctx.inject_service_ports(&[]);
        let script = r#"if "snmp" in service_ports { service_ports["snmp"] } else { 161 }"#;
        let v = crate::expr::eval_script(script, &mut ctx.vars, "t").unwrap();
        assert_eq!(v, serde_json::json!(161));
    }

    fn creds(user: Option<&str>, pw: Option<&str>, tok: Option<&str>) -> Credentials {
        Credentials {
            username: user.map(str::to_string),
            password: pw.map(str::to_string),
            token: tok.map(str::to_string),
        }
    }

    #[test]
    fn no_credentials_sets_cred_enabled_false_only() {
        let mut ctx = Context::new("h", Some(80), "http", None);
        ctx.inject_credentials(None);
        assert_eq!(ctx.vars["cred_enabled"], Value::Bool(false));
        assert!(!ctx.vars.contains_key("cred_username"));
        assert!(!ctx.vars.contains_key("cred_password"));
        assert!(!ctx.vars.contains_key("cred_token"));
    }

    #[test]
    fn credentials_injected_as_vars() {
        let mut ctx = Context::new("h", Some(80), "http", None);
        ctx.inject_credentials(Some(&creds(Some("admin"), Some("pw"), None)));
        assert_eq!(ctx.vars["cred_enabled"], Value::Bool(true));
        assert_eq!(ctx.vars["cred_username"], Value::String("admin".into()));
        assert_eq!(ctx.vars["cred_password"], Value::String("pw".into()));
        assert!(!ctx.vars.contains_key("cred_token"));
        let rendered =
            crate::expr::interpolate("{{cred_username}}:{{cred_password}}", &ctx.vars).unwrap();
        assert_eq!(rendered, "admin:pw");
    }

    #[test]
    fn credentials_vars_win_over_yaml_vars() {
        let mut ctx = Context::new("h", Some(80), "http", None);
        ctx.inject_credentials(Some(&creds(Some("admin"), None, Some("tok"))));
        let mut yaml = indexmap::IndexMap::new();
        yaml.insert("cred_token".to_string(), Value::String("from-yaml".into()));
        yaml.insert("cred_enabled".to_string(), Value::Bool(false));
        ctx.seed_vars(&yaml);
        assert_eq!(ctx.vars["cred_token"], Value::String("tok".into()));
        assert_eq!(ctx.vars["cred_enabled"], Value::Bool(true));
    }

    #[test]
    fn cred_enabled_usable_in_condition() {
        let mut ctx = Context::new("h", Some(80), "http", None);
        ctx.inject_credentials(Some(&creds(Some("admin"), None, None)));
        assert!(crate::expr::eval_condition("cred_enabled", &ctx.vars).unwrap());
    }

    #[test]
    fn redact_masks_password_and_token_not_username() {
        let mut ctx = Context::new("h", Some(80), "http", None);
        ctx.inject_credentials(Some(&creds(Some("admin"), Some("hunter2"), Some("tok-1"))));
        assert_eq!(
            ctx.redact("user=admin pass=hunter2 auth=Bearer tok-1"),
            "user=admin pass=<redacted> auth=Bearer <redacted>"
        );
    }

    #[test]
    fn redact_without_credentials_is_identity() {
        let ctx = Context::new("h", Some(80), "http", None);
        assert_eq!(ctx.redact("hunter2"), "hunter2");
    }

    #[test]
    fn redact_is_single_pass_for_short_secrets() {
        let mut ctx = Context::new("h", Some(80), "http", None);
        // "d" must not match inside the "<redacted>" inserted for "dd".
        ctx.inject_credentials(Some(&creds(Some("u"), Some("d"), Some("dd"))));
        assert_eq!(ctx.redact("x dd y"), "x <redacted> y");
        assert!(ctx.has_secrets());
    }

    #[test]
    fn short_secret_is_masked_only_as_a_whole_token() {
        // #2240: a default password such as `admin` must not eat other words.
        let mut ctx = Context::new("h", Some(80), "http", None);
        ctx.inject_credentials(Some(&creds(Some("admin"), Some("admin"), None)));
        assert_eq!(
            ctx.redact("administrator sysadmin admin_panel ADMIN /admin/x.php pw=admin;admin"),
            "administrator sysadmin admin_panel ADMIN /<redacted>/x.php pw=<redacted>;<redacted>"
        );
        // Start and end of the string count as boundaries.
        assert_eq!(ctx.redact("admin"), "<redacted>");
        // Its Basic-auth base64 is long, so it is still masked inside a header.
        assert_eq!(
            ctx.redact("Authorization: Basic YWRtaW46YWRtaW4="),
            "Authorization: Basic <redacted>"
        );
    }

    #[test]
    fn short_secret_hex_form_is_masked_inside_hex() {
        let mut ctx = Context::new("h", Some(80), "http", None);
        ctx.inject_credentials(Some(&creds(None, Some("pw1"), None)));
        assert_eq!(
            ctx.redact("0000000a707731000000"),
            "0000000a<redacted>000000"
        );
    }

    #[test]
    fn render_redacted_masks_strings_inside_objects_before_escaping() {
        let mut ctx = Context::new("h", Some(80), "http", None);
        ctx.inject_credentials(Some(&creds(Some("admin"), Some("admin"), None)));
        ctx.set(
            "r",
            serde_json::json!({"responses": ["+OK\r\nadmin\r\n"], "admin": 1}),
        );
        let out = ctx.render_redacted("{{r.responses}} {{r}}");
        assert!(!out.contains("admin"), "leaked: {out}");
        assert!(out.contains("<redacted>"));
    }

    #[test]
    fn render_redacted_masks_a_numeric_password_in_a_json_number() {
        let mut ctx = Context::new("h", Some(80), "http", None);
        ctx.inject_credentials(Some(&creds(Some("u"), Some("1234"), None)));
        ctx.set("r", serde_json::json!({"pin": 1234, "n": 5}));
        assert_eq!(
            ctx.render_redacted("{{r}}"),
            r#"{"n":5,"pin":"<redacted>"}"#
        );
    }

    #[test]
    fn long_secret_is_masked_anywhere() {
        let mut ctx = Context::new("h", Some(80), "http", None);
        ctx.inject_credentials(Some(&creds(None, Some("s3cretPassw0rd"), None)));
        assert_eq!(ctx.redact("xxs3cretPassw0rdyy"), "xx<redacted>yy");
    }

    #[test]
    fn rejected_short_match_does_not_hide_a_later_one() {
        let mut ctx = Context::new("h", Some(80), "http", None);
        ctx.inject_credentials(Some(&creds(None, Some("ab"), Some("b c"))));
        // `ab` at 1 is glued to `x`, so the scan moves on and tries `b c` at
        // 2, which is glued to `a`: nothing is masked.
        assert_eq!(ctx.redact("xab c"), "xab c");
        assert_eq!(ctx.redact("x ab c"), "x <redacted> c");
        assert_eq!(ctx.redact("é-ab-é"), "é-<redacted>-é");
    }

    #[test]
    fn render_redacted_keeps_template_words_and_masks_values() {
        let mut ctx = Context::new("h", Some(80), "http", None);
        ctx.inject_credentials(Some(&creds(Some("admin"), Some("admin"), None)));
        ctx.set("body", Value::String("logged in as admin".into()));
        assert_eq!(
            ctx.render_redacted("Sphider /admin/admin.php: {{body}} pw={{cred_password}}"),
            "Sphider /admin/admin.php: logged in as <redacted> pw=<redacted>"
        );
        // Undefined variable: lenient, the template comes back unchanged.
        assert_eq!(ctx.render_redacted("x {{nope}}"), "x {{nope}}");
    }
}
