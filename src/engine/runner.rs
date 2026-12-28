use std::sync::Arc;

use serde_json::Value;
use tracing::{debug, info, warn};

use crate::checks::http::HttpClients;
use crate::crawl::{CrawlCache, CrawlConfig};
use crate::error::Result;
use crate::model::finding::Finding;
use crate::model::step::{LoopConfig, Step};
use crate::model::test_def::{Selectable, TestDef};
use crate::oob::OobServer;
use crate::scan::request::{Credentials, DiscoveredService};

use super::context::Context;
use super::gate::Gate;
use super::greeting::{self, GreetingCache};
use super::shared_get::{self, SharedGets};
use super::step::execute_step;

pub struct Runner {
    pub oob_server: Option<Arc<OobServer>>,
    /// Scan-level credentials, injected into every test context as `cred_*` vars.
    credentials: Option<Arc<Credentials>>,
    /// Every service of the scan request, exposed to each test as `service_ports`.
    services: Arc<Vec<DiscoveredService>>,
    /// One crawl per origin for the whole scan, shared by every `http_crawl` step.
    crawl: Arc<CrawlCache>,
    /// One greeting read per port for the whole scan, shared by the tests that
    /// only listen.
    greetings: Arc<GreetingCache>,
    /// The scan's detectors, which skip the tests of what is not there.
    gate: Gate,
    /// One reply per plain GET for the whole scan.
    shared_gets: Arc<SharedGets>,
    /// The scan's HTTP clients, so requests reuse connections.
    http_clients: Arc<HttpClients>,
}

impl Runner {
    pub fn new(oob_server: Option<Arc<OobServer>>) -> Self {
        Self {
            oob_server,
            credentials: None,
            services: Arc::new(Vec::new()),
            crawl: Arc::new(CrawlCache::new(CrawlConfig::default())),
            greetings: Arc::default(),
            shared_gets: Arc::default(),
            gate: Gate::default(),
            http_clients: Arc::default(),
        }
    }

    /// Crawl limits of the scan (`crawl:` of the request; see [`CrawlConfig`]).
    pub fn with_crawl(mut self, cfg: CrawlConfig) -> Self {
        self.crawl = Arc::new(CrawlCache::new(cfg));
        self
    }

    /// Skip the tests these detectors rule out (see [`crate::engine::gate`]).
    pub fn with_detectors(mut self, detectors: Vec<Arc<TestDef>>) -> Self {
        self.gate = Gate::new(detectors);
        self
    }

    /// Attach scan credentials (see [`Context::inject_credentials`]).
    pub fn with_credentials(mut self, credentials: Option<Credentials>) -> Self {
        self.credentials = credentials.map(Arc::new);
        self
    }

    /// Attach the scan's discovered services (see [`Context::inject_service_ports`]).
    pub fn with_services(mut self, services: Vec<DiscoveredService>) -> Self {
        self.services = Arc::new(services);
        self
    }

    pub async fn run(
        &self,
        def: &TestDef,
        target_host: impl Into<String>,
        target_port: Option<u16>,
        target_service: &str,
    ) -> Result<Vec<Finding>> {
        if skip_for_missing_credentials(def, self.credentials.is_some()) {
            return Ok(Vec::new());
        }

        let host = target_host.into();
        if let Some(port) = target_port {
            if !self.wanted(def, &host, port, target_service).await {
                return Ok(Vec::new());
            }
        }
        self.run_test(def, host, target_port, target_service).await
    }

    /// `false` when detectors speak for `def` and none of them finds anything on
    /// this port. A detector that fails counts as finding something.
    async fn wanted(&self, def: &TestDef, host: &str, port: u16, service: &str) -> bool {
        let mut ruled_out = false;
        for detector in self.gate.detectors_for(def, service) {
            let answer = self.gate.answer(detector, port, service);
            let found = *answer
                .get_or_init(|| async {
                    let run = self.run_test(detector, host.to_string(), Some(port), service);
                    let found = run.await.map_or(true, |findings| !findings.is_empty());
                    if !found {
                        warn!(
                            detector = %detector.name,
                            port,
                            "not found: the tests it gates are skipped on this port"
                        );
                    }
                    found
                })
                .await;
            if found {
                return true;
            }
            ruled_out = true;
        }
        !ruled_out
    }

    async fn run_test(
        &self,
        def: &TestDef,
        target_host: String,
        target_port: Option<u16>,
        target_service: &str,
    ) -> Result<Vec<Finding>> {
        let mut ctx = Context::new(
            target_host,
            target_port,
            target_service,
            self.oob_server.clone(),
        );
        ctx.inject_credentials(self.credentials.as_deref());
        ctx.inject_service_ports(&self.services);
        ctx.crawl = Some(self.crawl.clone());
        if greeting::only_listens(def) {
            ctx.greetings = Some(self.greetings.clone());
        }
        ctx.http_clients = self.http_clients.clone();
        if shared_get::may_share(def) {
            ctx.shared_gets = Some(self.shared_gets.clone());
        }
        ctx.seed_vars(&def.vars);

        info!(test = %def.uid, name = %def.name, target = %ctx.target_label(), "starting test");

        let steps = &def.steps;
        let mut i = 0;
        while i < steps.len() {
            let step = &steps[i];
            debug!(step = %step.id, action = %step.action, "executing step");

            let stop = if let Some(loop_cfg) = &step.loop_cfg {
                // Group this loop step with immediately following non-loop steps so
                // a match step sees the probe result from the same iteration.
                // wait_oob is excluded — it's a one-shot wait that must run after
                // the full injection loop, not once per iteration.
                let tail = steps[i + 1..]
                    .iter()
                    .take_while(|s| s.loop_cfg.is_none() && s.action != "wait_oob")
                    .count();
                let group = &steps[i..i + 1 + tail];
                let stop = run_loop_group(group, loop_cfg, def, &mut ctx)
                    .await
                    .map_err(|e| redact_error(e, def, step, &ctx))?;
                i += 1 + tail;
                stop
            } else {
                i += 1;
                execute_step(step, def, &mut ctx, None)
                    .await
                    .map_err(|e| redact_error(e, def, step, &ctx))?
            };

            if stop {
                info!(step = %step.id, "stop requested — halting test");
                break;
            }
        }

        info!(test = %def.uid, findings = ctx.findings.len(), "test complete");

        Ok(ctx.findings)
    }
}

/// Step errors bubble up to the scan manager's `test error` warn log, and some
/// (Rhai runtime errors, template errors) can quote variable values. When the
/// scan carries credentials, re-wrap the error with its text redacted.
fn redact_error(
    e: crate::error::NoctisError,
    def: &TestDef,
    step: &Step,
    ctx: &Context,
) -> crate::error::NoctisError {
    if !ctx.has_secrets() {
        return e;
    }
    crate::error::NoctisError::StepError {
        test: def.uid.to_string(),
        step: step.id.clone(),
        message: ctx.redact(&e.to_string()),
    }
}

/// `true` when `def` declares `requires_credentials: true` but the scan has none.
/// Such a feed is skipped cleanly — no finding, only a debug log.
pub fn skip_for_missing_credentials(def: &impl Selectable, has_credentials: bool) -> bool {
    if def.requires_credentials() && !has_credentials {
        debug!(test = %def.uid(), name = %def.name(), "requires credentials, none supplied — skipped");
        return true;
    }
    false
}

/// Upper bound on the items a `loop: over_expr:` may yield. A list built from a target's
/// reply (crawled links, parsed records) is attacker-sized: past this the tail is dropped
/// with a warning, so one hostile site cannot pin a test in an endless loop.
pub(crate) const MAX_LOOP_ITEMS: usize = 10_000;

/// Evaluate a `loop: over_expr:` and return the list it yields. `()` (nothing to iterate,
/// e.g. an empty optional result) and a reference to a variable that was never stored are
/// an empty list; any other non-array value or error aborts the test, never silently a
/// one-item loop.
fn loop_items_from_expr(
    code: &str,
    vars: &std::collections::HashMap<String, Value>,
    step_id: &str,
) -> Result<Vec<Value>> {
    let value = match crate::expr::eval_value(code, vars, step_id) {
        Ok(v) => v,
        // The list reads a variable that was never stored — the step meant to store it
        // failed (port closed, timeout…), and a `condition:` cannot guard this, as it runs
        // per item. Nothing to iterate: skip the loop, like a request that got no reply.
        Err(crate::error::NoctisError::ExprError { message, .. })
            if message.contains("Variable not found") =>
        {
            debug!(step = %step_id, "loop over_expr: {message} — nothing to iterate");
            return Ok(Vec::new());
        }
        Err(e) => return Err(e),
    };
    match value {
        Value::Array(mut items) => {
            if items.len() > MAX_LOOP_ITEMS {
                warn!(
                    step = %step_id,
                    items = items.len(),
                    max = MAX_LOOP_ITEMS,
                    "loop over_expr yielded too many items — truncated"
                );
                items.truncate(MAX_LOOP_ITEMS);
            }
            Ok(items)
        }
        Value::Null => Ok(Vec::new()),
        other => Err(crate::error::NoctisError::ExprError {
            step: step_id.to_string(),
            message: format!(
                "loop over_expr must evaluate to an array, got {}",
                match other {
                    Value::Bool(_) => "a boolean",
                    Value::Number(_) => "a number",
                    Value::String(_) => "a string",
                    Value::Object(_) => "a map",
                    _ => "another value",
                }
            ),
        }),
    }
}

async fn run_loop_group(
    steps: &[Step],
    cfg: &LoopConfig,
    def: &TestDef,
    ctx: &mut Context,
) -> Result<bool> {
    let items: Vec<Value> = if let Some(list) = &cfg.over {
        list.clone()
    } else if let Some(code) = &cfg.over_expr {
        loop_items_from_expr(code, &ctx.vars, &steps[0].id)?
    } else if let Some(count) = cfg.count {
        (0..count).map(|i| Value::Number(i.into())).collect()
    } else {
        warn!(step = %steps[0].id, "loop has none of 'over', 'over_expr' or 'count'");
        return Ok(false);
    };

    let var = cfg.var.as_str();
    for item in items {
        for step in steps {
            // Pass the loop variable to every step in the group so templates like
            // {{current_path}} in evidence strings resolve to the current item.
            if execute_step(step, def, ctx, Some((var, item.clone()))).await? {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::severity::Severity;
    use crate::model::step::{FindingSpec, StepOutcome};
    use indexmap::IndexMap;
    use uuid::Uuid;

    /// A feed whose single `match` step matches the raw password (so the
    /// `matched` evidence is the secret itself) and echoes the credential vars
    /// in every finding text field.
    fn cred_def(requires: bool) -> TestDef {
        let step: Step = serde_json::from_value(serde_json::json!({
            "id": "s",
            "action": "match",
            "source": "cred_password",
            "pattern": ".+",
        }))
        .unwrap();
        let mut step = step;
        step.on_match = Some(StepOutcome {
            condition: None,
            set_vars: None,
            stop: false,
            finding: Some(FindingSpec {
                title: Some("login {{cred_username}} / {{cred_password}}".into()),
                description: Some("token {{cred_token}}".into()),
                remediation: Some("rotate {{cred_password}}".into()),
                confidence_delta: 0.0,
                severity: None,
                evidence: Some("pw={{cred_password}} tok={{cred_token}}".into()),
                qod: 75,
                cves: None,
                cvss: None,
            }),
        });
        TestDef {
            uid: Uuid::new_v4(),
            name: "cred".into(),
            description: None,
            severity: Severity::High,
            confidence_base: 0.5,
            tags: vec![],
            gates: Vec::new(),
            gates_except: Vec::new(),
            author: None,
            version: None,
            references: vec![],
            cves: vec![],
            cvss: None,
            category: None,
            services: vec![],
            ports: vec![],
            requires_credentials: requires,
            includes: vec![],
            vars: IndexMap::new(),
            steps: vec![step],
        }
    }

    fn creds() -> Credentials {
        Credentials {
            username: Some("admin".into()),
            password: Some("hunter2-pw".into()),
            token: Some("tok-secret".into()),
        }
    }

    /// CVE-2025-41744: no mock can present the vendor's certificate (its key is
    /// not public), so the feed runs against a test certificate swapped in for
    /// the published fingerprint.
    #[tokio::test]
    async fn sprecon_default_certificate_feed_matches_by_fingerprint() {
        const FEED: &str =
            include_str!("../../tests/vulnerabilities/sprecon-e/CVE-2025-41744.yaml");
        const DEFAULT_SHA1: &str = "e9aff4f190833c5b0be2dfe1df3169b5c1ec9052";
        let (port, _h) = crate::checks::raw_socket::starttls_test_server::spawn_direct_tls().await;
        let sha1 = crate::checks::tls::inspect("127.0.0.1", port, 5)
            .await
            .unwrap()
            .cert_sha1
            .unwrap();
        assert!(FEED.contains(DEFAULT_SHA1));
        for (yaml, expected) in [
            (FEED.replace(DEFAULT_SHA1, &sha1), 1),
            (FEED.to_string(), 0),
        ] {
            let def: TestDef = serde_saphyr::from_str(&yaml).unwrap();
            let f = Runner::new(None)
                .run(&def, "127.0.0.1", Some(port), "https")
                .await
                .unwrap();
            assert_eq!(f.len(), expected);
        }
    }

    /// CVE-2025-31022 (#17081): PayU India 3.8.3 and earlier issues a real token on a
    /// POST to the token route, so the feed must not send one there. Inventory lower
    /// bounds can't see a request, hence this test.
    #[tokio::test]
    async fn payu_token_route_is_not_posted_on_383_and_earlier() {
        use axum::{http::Method, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        const FEED: &str =
            include_str!("../../tests/vulnerabilities/wordpress-payu-india/CVE-2025-31022.yaml");
        let def: TestDef = serde_saphyr::from_str(FEED).unwrap();
        for (version, posts) in [("3.8.1", 0), ("3.8.3", 0), ("3.8.5", 1)] {
            let seen = Arc::new(AtomicUsize::new(0));
            let counter = seen.clone();
            let readme = format!("=== PayU CommercePro Plugin ===\nStable tag: {version}\n");
            let app = Router::new().fallback(move |method: Method| async move {
                if method == Method::POST {
                    counter.fetch_add(1, Ordering::SeqCst);
                    return String::new();
                }
                readme
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move { axum::serve(listener, app).await });
            Runner::new(None)
                .run(&def, "127.0.0.1", Some(port), "http")
                .await
                .unwrap();
            assert_eq!(seen.load(Ordering::SeqCst), posts, "version {version}");
        }
    }

    #[tokio::test]
    async fn requires_credentials_without_creds_is_skipped() {
        let f = Runner::new(None)
            .run(&cred_def(true), "127.0.0.1", Some(1), "http")
            .await
            .unwrap();
        assert!(f.is_empty());
    }

    #[tokio::test]
    async fn requires_credentials_with_creds_runs() {
        let f = Runner::new(None)
            .with_credentials(Some(creds()))
            .run(&cred_def(true), "127.0.0.1", Some(1), "http")
            .await
            .unwrap();
        assert_eq!(f.len(), 1);
    }

    #[tokio::test]
    async fn finding_redacts_password_and_token() {
        let f = Runner::new(None)
            .with_credentials(Some(creds()))
            .run(&cred_def(false), "127.0.0.1", Some(1), "http")
            .await
            .unwrap();
        let json = serde_json::to_string(&f).unwrap();
        assert!(!json.contains("hunter2-pw"), "password leaked into finding");
        assert!(!json.contains("tok-secret"), "token leaked into finding");
        assert!(
            json.contains("login admin / <redacted>"),
            "expected redaction marker in finding"
        );
    }

    #[test]
    fn skip_helper_only_for_opted_in_feeds() {
        assert!(skip_for_missing_credentials(&cred_def(true), false));
        assert!(!skip_for_missing_credentials(&cred_def(true), true));
        assert!(!skip_for_missing_credentials(&cred_def(false), false));
    }

    #[tokio::test]
    async fn step_error_text_is_redacted_when_credentials_present() {
        // A script step whose runtime error quotes the token value.
        let yaml = r#"
uid: 7b0f1c62-3f0e-4c69-9a43-5d3a1f0c2e11
name: err-redact
severity: info
steps:
  - id: boom
    action: script
    code: "throw cred_token"
"#;
        let def: TestDef = serde_saphyr::from_str(yaml).expect("feed parses");
        let runner = Runner::new(None).with_credentials(Some(Credentials {
            username: None,
            password: None,
            token: Some("tok-very-secret".into()),
        }));
        let err = runner
            .run(&def, "127.0.0.1", Some(1), "http")
            .await
            .expect_err("script throws");
        let text = err.to_string();
        assert!(
            !text.contains("tok-very-secret"),
            "token leaked into step error"
        );
        assert!(text.contains("<redacted>"), "expected redaction marker");
    }

    /// A feed whose loop iterates a list computed from a variable (`loop: over_expr:`),
    /// keeping only the entries with parameters and injecting into each one.
    fn over_expr_feed(expr: &str) -> TestDef {
        let yaml = format!(
            r#"
uid: 3c4f2a9e-1b7d-4e55-8a61-0f2d9c3b7e40
name: over-expr
severity: info
confidence_base: 0.5
vars:
  site:
    endpoints:
      - {{ path: "/search.php", params: {{ q: "x", page: 2 }} }}
      - {{ path: "/static.html", params: {{}} }}
      - {{ path: "/view.cgi", params: {{ id: "7" }} }}
steps:
  - id: build
    action: script
    loop:
      over_expr: '{expr}'
      var: ep
    code: "with_param(ep.params, ep.inject, \"';x\")"
    store_as: query
  - id: report
    action: match
    source: query
    pattern: "%27%3Bx"
    on_match:
      finding:
        title: "hit"
        evidence: "{{{{ep.path}}}}?{{{{query}}}}"
        qod: 75
"#
        );
        serde_saphyr::from_str(&yaml).expect("feed parses")
    }

    #[tokio::test]
    async fn loop_over_expr_iterates_a_computed_list() {
        let expr = "let out = []; for e in site.endpoints.filter(|e| e.params.len() > 0) { \
                    for p in e.params.keys() { out.push(#{ path: e.path, params: e.params, inject: p }); } \
                    } out";
        let f = Runner::new(None)
            .run(&over_expr_feed(expr), "127.0.0.1", Some(1), "http")
            .await
            .unwrap();
        let evidence: Vec<String> = f
            .iter()
            .filter_map(|x| x.evidence.as_ref()?.response_excerpt.clone())
            .collect();
        assert_eq!(
            evidence,
            vec![
                // Map keys iterate sorted: `page` is injected before `q`.
                "/search.php?page=%27%3Bx&q=x".to_string(),
                "/search.php?page=2&q=%27%3Bx".to_string(),
                "/view.cgi?id=%27%3Bx".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn loop_over_expr_unit_is_an_empty_loop() {
        let f = Runner::new(None)
            .run(&over_expr_feed("()"), "127.0.0.1", Some(1), "http")
            .await
            .unwrap();
        assert!(f.is_empty());
    }

    #[tokio::test]
    async fn loop_over_expr_non_array_is_an_error() {
        let err = Runner::new(None)
            .run(&over_expr_feed("site"), "127.0.0.1", Some(1), "http")
            .await
            .expect_err("a map is not a list");
        assert!(
            err.to_string().contains("must evaluate to an array"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn loop_over_expr_on_a_never_stored_var_is_an_empty_loop() {
        let f = Runner::new(None)
            .run(
                &over_expr_feed("crawl.endpoints"),
                "127.0.0.1",
                Some(1),
                "http",
            )
            .await
            .unwrap();
        assert!(f.is_empty());
    }

    #[test]
    fn loop_items_from_expr_builds_past_the_cap() {
        // A nested builder over a large stored list must reach the cap (and be truncated)
        // rather than run out of Rhai operations.
        let endpoints: Vec<Value> = (0..MAX_LOOP_ITEMS + 5)
            .map(|i| serde_json::json!({ "path": format!("/p{i}"), "params": { "id": "1" } }))
            .collect();
        let vars = std::collections::HashMap::from([(
            "site".to_string(),
            serde_json::json!({ "endpoints": endpoints }),
        )]);
        let items = loop_items_from_expr(
            "let out = []; for e in site.endpoints.filter(|e| e.params.len() > 0) { \
             for p in e.params.keys() { out.push(#{ path: e.path, q: with_param(e.params, p, \"'\") }); } \
             } out",
            &vars,
            "s",
        )
        .unwrap();
        assert_eq!(items.len(), MAX_LOOP_ITEMS);
    }

    #[test]
    fn loop_items_from_expr_truncates_huge_lists() {
        let items = loop_items_from_expr(
            &format!("let a = []; a.pad({}, 0); a", MAX_LOOP_ITEMS + 5),
            &std::collections::HashMap::new(),
            "s",
        )
        .unwrap();
        assert_eq!(items.len(), MAX_LOOP_ITEMS);
    }

    /// End-to-end STARTTLS feed: cleartext greeting + `STARTTLS`, then
    /// `tcp_starttls` on the same handle, then a frame over TLS (#1837).
    fn starttls_feed() -> TestDef {
        let yaml = r#"
uid: 0d6d2f0e-6a8b-4f53-9d55-6f2b2c1e7a10
name: starttls
severity: info
confidence_base: 0.5
steps:
  - id: open
    action: tcp_open
    port: "{{port}}"
    read_banner: true
    timeout_secs: 3
  - id: ask
    action: tcp_send
    send: "STARTTLS\r\n"
    timeout_secs: 3
    store_as: ask
  - id: upgrade
    action: tcp_starttls
    condition: "ask.responded && ask.response.starts_with(\"220\")"
    store_as: tls
    timeout_secs: 3
  - id: ping
    action: tcp_send
    send: "PING"
    timeout_secs: 3
    store_as: pong
  - id: proof
    action: match
    condition: "tls.upgraded && pong.responded"
    source: pong.response
    pattern: "^PONG-TLS$"
    on_match:
      finding:
        title: "TLS via STARTTLS ({{tls.protocol_version}}, {{tls.cert_subject}})"
        qod: 97
"#;
        serde_saphyr::from_str(yaml).expect("feed parses")
    }

    #[tokio::test]
    async fn tcp_starttls_upgrades_a_tcp_open_handle() {
        let addr = crate::checks::raw_socket::starttls_test_server::spawn().await;
        let f = Runner::new(None)
            .run(&starttls_feed(), "127.0.0.1", Some(addr.port()), "smtp")
            .await
            .unwrap();
        assert_eq!(f.len(), 1, "finding expected over the upgraded socket");
        let title = &f[0].title;
        assert!(title.contains("TLSv1_"), "{title}");
        assert!(title.contains("noctis-starttls-test"), "{title}");
    }

    #[tokio::test]
    async fn tcp_starttls_failure_runs_on_failure_and_stores_error() {
        // No `tcp_open` before it: unknown handle → upgraded false.
        let yaml = r#"
uid: 1e7e3f1f-7b9c-4a64-8e66-7a3c3d2f8b21
name: starttls-nohandle
severity: info
steps:
  - id: upgrade
    action: tcp_starttls
    handle: nope
    store_as: tls
    on_failure:
      finding:
        title: "not upgraded: {{tls.error}}"
        qod: 50
"#;
        let def: TestDef = serde_saphyr::from_str(yaml).expect("feed parses");
        let f = Runner::new(None)
            .run(&def, "127.0.0.1", Some(1), "smtp")
            .await
            .unwrap();
        assert_eq!(f.len(), 1);
        assert!(f[0].title.contains("no such open handle"));
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn def(yaml: &str) -> TestDef {
        serde_saphyr::from_str(&format!("name: G\nseverity: info\n{yaml}")).unwrap()
    }

    /// A detector finding `mark` in the home page, and a test it gates.
    fn pair() -> (TestDef, TestDef) {
        let detector = def("uid: 00000000-0000-4000-8000-000000000001\n\
             gates: [app]\n\
             gates_except: [elsewhere]\n\
             steps:\n\
             - {id: g, action: http_request, port: '{{port}}', path: /, store_as: r}\n\
             - {id: m, action: match, source: r.body, pattern: mark, \
                on_match: {finding: {title: t, description: d, remediation: r, qod: 50}}}\n");
        let test = def("uid: 00000000-0000-4000-8000-000000000002\n\
             tags: [app]\n\
             steps:\n\
             - {id: g, action: http_request, port: '{{port}}', path: /probe}\n");
        (detector, test)
    }

    /// Serve `home`, and return the paths asked after running the gated test
    /// twice and an untagged one once.
    async fn asked(home: &'static str) -> Vec<String> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let log = seen.clone();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = request.split(' ').nth(1).unwrap_or("").to_string();
                log.lock().unwrap().push(path);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{home}",
                    home.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            }
        });
        let (detector, test) = pair();
        let mut other = test.clone();
        other.tags.clear();
        other.steps[0].path = Some("/other".into());
        let runner = Runner::new(None).with_detectors(vec![Arc::new(detector)]);
        let mut excepted = other.clone();
        excepted.tags = vec!["app".into(), "elsewhere".into()];
        excepted.steps[0].path = Some("/excepted".into());
        for def in [&test, &test, &other, &excepted] {
            let findings = runner
                .run(def, "127.0.0.1", Some(port), "http")
                .await
                .unwrap();
            assert!(findings.is_empty(), "a detector's finding is not reported");
        }
        let seen = seen.lock().unwrap().clone();
        seen
    }

    #[tokio::test]
    async fn gated_tests_run_only_where_the_detector_finds_something() {
        // One look at `/`; the two gated runs share the same probe reply.
        assert_eq!(
            asked("a mark").await,
            ["/", "/probe", "/other", "/excepted"]
        );
        assert_eq!(asked("plain").await, ["/", "/other", "/excepted"]);
    }
}
