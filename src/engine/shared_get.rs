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
//! - from a test that reads no `duration_ms`.
//!
//! Only a reply that says nothing about this one exchange is kept: no
//! `Set-Cookie` (a session or CSRF token must not be handed to two tests), no
//! server error or throttling status. Failures are never shared.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::OnceCell;

use crate::checks::http::{HttpResult, HttpVersion};
use crate::error::Result;
use crate::model::test_def::TestDef;

/// Largest body worth keeping.
const MAX_BODY: usize = 1024 * 1024;
/// Bodies and URLs kept per scan; past this, later replies are not shared.
const MAX_TOTAL: usize = 256 * 1024 * 1024;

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

type Cell = Arc<OnceCell<Option<Arc<HttpResult>>>>;

/// The scan's shared replies.
#[derive(Default)]
pub struct SharedGets {
    cells: Mutex<HashMap<Key, Cell>>,
    kept: AtomicUsize,
}

impl SharedGets {
    /// The reply for `key`: fetched by the first caller while the others wait
    /// for it. When that reply cannot be shared (or the request failed), every
    /// other caller fetches its own, side by side.
    pub async fn get_or_fetch<F, Fut>(&self, key: Key, fetch: F) -> Result<HttpResult>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<HttpResult>>,
    {
        let size = key.url.len();
        let cell = {
            let mut cells = self.cells.lock().unwrap_or_else(PoisonError::into_inner);
            cells.entry(key).or_default().clone()
        };
        let mut fetch = Some(fetch);
        let mut own = None;
        let shared = cell
            .get_or_init(|| async {
                let result = (fetch.take().expect("fetch once"))().await;
                let shared = result
                    .as_ref()
                    .ok()
                    .filter(|r| self.keep(r, size))
                    .map(|r| Arc::new(r.clone()));
                own = Some(result);
                shared
            })
            .await;
        match (own, shared) {
            (Some(result), _) => result,
            (None, Some(reply)) => Ok(HttpResult::clone(reply)),
            (None, None) => (fetch.take().expect("fetch once"))().await,
        }
    }

    /// Whether `reply` may be handed to another test; counts it if so.
    fn keep(&self, reply: &HttpResult, url_len: usize) -> bool {
        if reply.headers.contains_key("set-cookie")
            || reply.status >= 500
            || matches!(reply.status, 408 | 429)
            || reply.body.len() > MAX_BODY
        {
            return false;
        }
        let size = reply.body.len() + url_len;
        self.kept.fetch_add(size, Ordering::Relaxed) + size <= MAX_TOTAL
    }
}

/// `true` when nothing in `def` reads how long a request took: a shared reply
/// carries the duration of someone else's request.
pub fn may_share(def: &TestDef) -> bool {
    serde_json::to_string(def).is_ok_and(|s| !s.contains(".duration_ms"))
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
        for path in ["/cookie", "/busy", "/a?x=1"] {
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

    #[tokio::test]
    async fn concurrent_callers_wait_for_one_fetch_and_failures_are_not_shared() {
        let shared = SharedGets::default();
        let key = || Key {
            method: "GET".into(),
            url: "http://h/".into(),
            follow_redirects: true,
            tls_insecure: false,
            timeout_secs: 10,
            version: HttpVersion::Http11,
        };
        let calls = AtomicUsize::new(0);
        let fail = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            Err(crate::error::NoctisError::Tcp("refused".into()))
        };
        let (a, b) = tokio::join!(
            shared.get_or_fetch(key(), fail),
            shared.get_or_fetch(key(), fail)
        );
        assert!(a.is_err() && b.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
