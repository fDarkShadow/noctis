//! One reply per plain GET and scan.
//!
//! Many tests start by reading the same page: the home page, a product's
//! `readme`, its login form. Against a remote target each of those requests
//! costs a round trip, so the first reply is shared with the others.
//!
//! Only a request that cannot depend on who asks, or on when, is shared:
//!
//! - a `GET` or `HEAD` with no body, no `headers:` and no query string;
//! - from a test that has so far done nothing but such requests (after a POST,
//!   a socket exchange, a query string, a `sleep`… it reads for itself, since
//!   it may be looking for what it just changed);
//! - for a URL the test has not requested yet;
//! - from a test that reads no `duration_ms` and builds no request out of
//!   anything it read (a Digest nonce, a form token, the server's `Date`).
//!
//! Only a reply that says nothing about this one exchange is kept: a success,
//! a redirect or a 404, without `Set-Cookie` or `WWW-Authenticate` (a session
//! or a nonce must not be handed to two tests). Failures are never shared, and
//! a kept reply expires after [`TTL`], so a passing state of the target does
//! not follow the scan to its end.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::OnceCell;

use crate::checks::http::{HttpResult, HttpVersion};
use crate::error::Result;
use crate::model::step::Step;
use crate::model::test_def::TestDef;

/// Largest body worth keeping.
const MAX_BODY: usize = 1024 * 1024;
/// Bodies and URLs kept per scan; past this, later replies are not shared.
const MAX_TOTAL: usize = 256 * 1024 * 1024;
/// How long a kept reply is served.
const TTL: Duration = Duration::from_secs(60);

/// What a reply depends on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    pub method: String,
    pub url: String,
    pub follow_redirects: bool,
    pub tls_insecure: bool,
    pub timeout_secs: u64,
    pub version: HttpVersion,
}

/// What the first fetch left behind: when, and the reply if it can be shared.
type Fetched = (Instant, Option<Arc<HttpResult>>);
type Cell = Arc<OnceCell<Fetched>>;

struct Cells {
    map: HashMap<Key, Cell>,
    /// When expired replies were last dropped.
    swept: Instant,
}

/// The scan's shared replies.
pub struct SharedGets {
    cells: Mutex<Cells>,
    kept: AtomicUsize,
    ttl: Duration,
}

impl Default for SharedGets {
    fn default() -> Self {
        Self::with_ttl(TTL)
    }
}

impl SharedGets {
    fn with_ttl(ttl: Duration) -> Self {
        Self {
            cells: Mutex::new(Cells {
                map: HashMap::new(),
                swept: Instant::now(),
            }),
            kept: AtomicUsize::new(0),
            ttl,
        }
    }

    /// The reply for `key`: fetched by the first caller while the others wait
    /// for it. When that reply cannot be shared (or the request failed), every
    /// other caller fetches its own, side by side.
    pub async fn get_or_fetch<F, Fut>(&self, key: Key, fetch: F) -> Result<HttpResult>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<HttpResult>>,
    {
        let size = key.url.len();
        let cell = self.cell(key);
        let mut fetch = Some(fetch);
        let mut own = None;
        let (_, shared) = cell
            .get_or_init(|| async {
                let result = (fetch.take().expect("fetch once"))().await;
                let shared = result
                    .as_ref()
                    .ok()
                    .filter(|r| self.keep(r, size))
                    .map(|r| Arc::new(r.clone()));
                own = Some(result);
                (Instant::now(), shared)
            })
            .await;
        match (own, shared) {
            (Some(result), _) => result,
            (None, Some(reply)) => Ok(HttpResult::clone(reply)),
            (None, None) => (fetch.take().expect("fetch once"))().await,
        }
    }

    /// The cell of `key`, a fresh one when the last reply has expired.
    /// Expired replies of other URLs are dropped once per lifetime, so they
    /// neither stay in memory nor count against [`MAX_TOTAL`].
    fn cell(&self, key: Key) -> Cell {
        let mut cells = self.cells.lock().unwrap_or_else(PoisonError::into_inner);
        if cells.swept.elapsed() >= self.ttl {
            cells.swept = Instant::now();
            cells.map.retain(|key, cell| {
                let Some((at, reply)) = cell.get() else {
                    return true;
                };
                let expired = at.elapsed() >= self.ttl;
                if let (true, Some(reply)) = (expired, reply) {
                    self.kept
                        .fetch_sub(reply.body.len() + key.url.len(), Ordering::Relaxed);
                }
                !expired
            });
        }
        let url_len = key.url.len();
        let cell = cells.map.entry(key).or_default();
        if let Some((at, reply)) = cell.get() {
            if at.elapsed() >= self.ttl {
                if let Some(reply) = reply {
                    self.kept
                        .fetch_sub(reply.body.len() + url_len, Ordering::Relaxed);
                }
                *cell = Cell::default();
            }
        }
        cell.clone()
    }

    /// Whether `reply` may be handed to another test; counts it if so.
    fn keep(&self, reply: &HttpResult, url_len: usize) -> bool {
        if !matches!(reply.status, 200..=399 | 404)
            || reply.headers.contains_key("set-cookie")
            || reply.headers.contains_key("www-authenticate")
            || reply.body.len() > MAX_BODY
        {
            return false;
        }
        let size = reply.body.len() + url_len;
        if self.kept.fetch_add(size, Ordering::Relaxed) + size <= MAX_TOTAL {
            return true;
        }
        self.kept.fetch_sub(size, Ordering::Relaxed);
        false
    }
}

/// Variables the engine sets before a test starts.
const BUILTINS: [&str; 13] = [
    "target_host",
    "port",
    "target_port",
    "scheme",
    "oob_token",
    "oob_url",
    "oob_host",
    "oob_port",
    "oob_enabled",
    "cred_enabled",
    "cred_username",
    "cred_password",
    "cred_token",
];

/// `true` when the replies `def` reads may be another test's: it reads no
/// request duration (a shared reply carries someone else's), and every request
/// it sends is made of what is known before it starts. A request built from a
/// value computed on the way may carry a nonce, a token or a date taken from a
/// reply, which has to be that test's own.
pub fn may_share(def: &TestDef) -> bool {
    if !serde_json::to_string(def).is_ok_and(|s| !s.contains(".duration_ms")) {
        return false;
    }
    // Loop variables over a fixed list or a count are known too; `over_expr`
    // ones are computed.
    let known = |name: &str| {
        BUILTINS.contains(&name)
            || def.vars.contains_key(name)
            || def.steps.iter().any(|s| {
                s.loop_cfg
                    .as_ref()
                    .is_some_and(|l| l.var == name && l.over_expr.is_none())
            })
    };
    def.steps.iter().all(|step| {
        request_fields(step)
            .iter()
            .flat_map(|field| field.split("{{").skip(1))
            .all(|rest| {
                let name = rest.split(['.', '[', '}']).next().unwrap_or("");
                known(name.trim())
            })
    })
}

/// Every text `step` puts on the wire.
fn request_fields(step: &Step) -> Vec<&str> {
    let one = [
        &step.method,
        &step.path,
        &step.body,
        &step.port,
        &step.send,
        &step.send_hex,
        &step.username,
        &step.password,
        &step.command,
        &step.community,
    ];
    let mut fields: Vec<&str> = one.into_iter().flatten().map(String::as_str).collect();
    for (name, value) in step.headers.iter().flatten() {
        fields.extend([name.as_str(), value.as_str()]);
    }
    for list in [&step.commands, &step.credentials, &step.communities] {
        fields.extend(list.iter().map(String::as_str));
    }
    fields
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Runner;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn def(steps: &str) -> TestDef {
        serde_saphyr::from_str(&format!(
            "uid: 00000000-0000-4000-8000-000000000000\nname: G\nseverity: info\nsteps:\n{steps}"
        ))
        .unwrap()
    }

    /// A server counting the requests of each `METHOD path`.
    async fn server() -> (u16, Arc<Mutex<HashMap<String, usize>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
        let log = seen.clone();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let log = log.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let line = request.split(" HTTP/").next().unwrap_or("").to_string();
                    let (status, extra) = match line.as_str() {
                        "GET /cookie" => ("200 OK", "Set-Cookie: s=1\r\n"),
                        "GET /busy" => ("503 Service Unavailable", ""),
                        "GET /denied" => ("403 Forbidden", ""),
                        "GET /digest" => ("200 OK", "WWW-Authenticate: Digest nonce=1\r\n"),
                        _ => ("200 OK", ""),
                    };
                    *log.lock().unwrap().entry(line).or_default() += 1;
                    let reply = format!(
                        "HTTP/1.1 {status}\r\n{extra}Content-Length: 2\r\nConnection: close\r\n\r\nok"
                    );
                    let _ = sock.write_all(reply.as_bytes()).await;
                });
            }
        });
        (port, seen)
    }

    /// Run each test twice in one scan and return how often each line was asked.
    async fn run_twice(steps: &str) -> HashMap<String, usize> {
        let (port, seen) = server().await;
        let runner = Runner::new(None);
        let def = def(steps);
        for _ in 0..2 {
            runner
                .run(&def, "127.0.0.1", Some(port), "http")
                .await
                .unwrap();
        }
        let seen = seen.lock().unwrap().clone();
        seen
    }

    fn get(path: &str) -> String {
        format!("  - {{id: g, action: http_request, port: '{{{{port}}}}', path: '{path}'}}\n")
    }

    #[tokio::test]
    async fn a_plain_get_is_sent_once() {
        let seen = run_twice(&get("/a")).await;
        assert_eq!(seen["GET /a"], 1);
    }

    #[tokio::test]
    async fn cookies_errors_and_queries_are_not_shared() {
        for path in ["/cookie", "/busy", "/denied", "/digest", "/a?x=1"] {
            let seen = run_twice(&get(path)).await;
            assert_eq!(seen[&format!("GET {path}")], 2, "{path}");
        }
    }

    #[tokio::test]
    async fn a_test_reads_for_itself_after_acting_on_the_target() {
        for first in [
            "method: POST, path: /p, body: x",
            "path: '/p?cmd=1'",
            "path: /p, headers: {X-A: b}",
        ] {
            let steps = format!(
                "  - {{id: p, action: http_request, port: '{{{{port}}}}', {first}}}\n{}",
                get("/result")
            );
            let seen = run_twice(&steps).await;
            assert_eq!(seen["GET /result"], 2, "{first}");
        }
        let steps = format!(
            "  - {{id: s, action: sleep, duration_ms: 1}}\n{}",
            get("/r")
        );
        assert_eq!(run_twice(&steps).await["GET /r"], 2);
    }

    #[tokio::test]
    async fn a_second_read_of_the_same_url_goes_out() {
        let steps = format!("{}{}", get("/a"), get("/a").replace("id: g", "id: h"));
        // Run 1: one shared fetch, one fresh. Run 2: only the fresh one.
        assert_eq!(run_twice(&steps).await["GET /a"], 3);
    }

    #[tokio::test]
    async fn a_test_timing_its_requests_is_never_served_from_cache() {
        let steps = concat!(
            "  - {id: g, action: http_request, port: '{{port}}', path: /t, store_as: t}\n",
            "  - {id: c, action: script, code: 't.duration_ms', condition: 'false'}\n",
        );
        assert_eq!(run_twice(steps).await["GET /t"], 2);
    }

    #[test]
    fn a_request_built_from_a_reply_is_not_shared() {
        let known = "  - {id: a, action: http_request, path: '/{{p}}/{{i}}/{{oob_token}}', \
                     loop: {var: i, count: 2}}\n";
        let mut d = def(known);
        d.vars.insert("p".into(), serde_json::json!("x"));
        assert!(may_share(&d));
        for steps in [
            "  - {id: a, action: http_request, path: /}\n  - {id: b, action: http_request, method: POST, body: 't={{token}}'}\n",
            "  - {id: a, action: http_request, path: /, headers: {Authorization: 'Digest {{ auth.value }}'}}\n",
            "  - {id: a, action: http_request, path: '{{e.path}}', loop: {var: e, over_expr: 'x'}}\n",
        ] {
            assert!(!may_share(&def(steps)), "{steps}");
        }
    }

    fn key() -> Key {
        Key {
            method: "GET".into(),
            url: "http://h/".into(),
            follow_redirects: true,
            tls_insecure: false,
            timeout_secs: 10,
            version: HttpVersion::Http11,
        }
    }

    fn reply() -> HttpResult {
        HttpResult {
            status: 200,
            headers: HashMap::new(),
            body: "ok".into(),
            body_md5: String::new(),
            duration_ms: 1,
            url: "http://h/".into(),
            http_version: "1.1".into(),
        }
    }

    /// Ask twice, side by side, then once more; return the requests sent.
    async fn ask(shared: &SharedGets, ok: bool) -> usize {
        let calls = AtomicUsize::new(0);
        let fetch = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
            if ok {
                Ok(reply())
            } else {
                Err(crate::error::NoctisError::Tcp("refused".into()))
            }
        };
        let (a, b) = tokio::join!(
            shared.get_or_fetch(key(), fetch),
            shared.get_or_fetch(key(), fetch)
        );
        assert_eq!((a.is_ok(), b.is_ok()), (ok, ok));
        let _ = shared.get_or_fetch(key(), fetch).await;
        calls.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn concurrent_callers_wait_for_one_fetch_and_failures_are_not_shared() {
        assert_eq!(ask(&SharedGets::default(), true).await, 1);
        assert_eq!(ask(&SharedGets::default(), false).await, 3);
    }

    #[tokio::test]
    async fn expired_replies_of_other_urls_are_dropped() {
        let shared = SharedGets::with_ttl(Duration::from_millis(30));
        let _ = shared.get_or_fetch(key(), || async { Ok(reply()) }).await;
        assert!(shared.kept.load(Ordering::SeqCst) > 0);
        tokio::time::sleep(Duration::from_millis(40)).await;
        let other = Key {
            url: "http://h/other".into(),
            ..key()
        };
        let _ = shared.cell(other);
        assert_eq!(shared.kept.load(Ordering::SeqCst), 0);
        assert_eq!(shared.cells.lock().unwrap().map.len(), 1);
    }

    #[tokio::test]
    async fn an_expired_reply_is_fetched_again() {
        let shared = SharedGets::with_ttl(Duration::ZERO);
        // The waiter still takes the reply it waited for; the next one does not.
        assert_eq!(ask(&shared, true).await, 2);
    }
}
