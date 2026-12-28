//! `skip_absent_apps`: leave out the tests of an application that is not there.
//!
//! About four web tests in ten look for a WordPress core, plugin or theme flaw.
//! They all reach WordPress under the same few directories, so one look there,
//! once per web port, tells whether any of them can find anything.
//!
//! The answer errs on the side of running: a port that does not answer, or
//! answers with an authentication, throttling or server error, is taken to have
//! WordPress. It can still be wrong for an installation that hides all of its
//! usual marks, which is why the option is off by default.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use indexmap::IndexMap;
use tokio::sync::OnceCell;

use crate::checks::http::{HttpClients, HttpResult, HttpVersion};
use crate::model::test_def::TestDef;

/// Directories the WordPress tests look in.
const ROOTS: [&str; 5] = ["", "/wordpress", "/blog", "/wp", "/shop"];

/// What is asked under each root, `/` first.
const PATHS: [&str; 4] = [
    "/",
    "/wp-login.php",
    "/wp-includes/css/dashicons.min.css",
    "/xmlrpc.php",
];

/// Text only a WordPress writes (compared in lower case).
const MARKS: [&str; 7] = [
    "/wp-content/",
    "/wp-includes/",
    "wp-submit",
    "content=\"wordpress",
    "xml-rpc server accepts post requests only",
    "dashicons",
    "api.w.org",
];

/// One answer per web origin and scan.
#[derive(Default)]
pub struct AppGate {
    wordpress: Mutex<HashMap<String, Arc<OnceCell<bool>>>>,
}

/// `true` for a test that can only find something on a WordPress.
pub fn needs_wordpress(def: &TestDef) -> bool {
    def.tags.iter().any(|t| t.starts_with("wordpress"))
}

impl AppGate {
    /// Whether `origin` (`scheme://host:port`) may run a WordPress. Looked up by
    /// the first caller while the others wait for it.
    pub async fn has_wordpress(&self, clients: &HttpClients, origin: &str) -> bool {
        let cell = {
            let mut cells = self
                .wordpress
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            cells.entry(origin.to_string()).or_default().clone()
        };
        *cell
            .get_or_init(|| async {
                let found = look(clients, origin).await;
                if !found {
                    tracing::warn!(
                        origin,
                        "no WordPress found: its tests are skipped (skip_absent_apps)"
                    );
                }
                found
            })
            .await
    }
}

async fn look(clients: &HttpClients, origin: &str) -> bool {
    let Ok(check) = clients.check(true, true, 10, HttpVersion::Http11) else {
        return true;
    };
    let headers = IndexMap::new();
    for root in ROOTS {
        for path in PATHS {
            let url = format!("{origin}{root}{path}");
            match check.run("GET", &url, &headers, None).await {
                Ok(reply) if marked(&reply) => return true,
                Ok(reply) if unclear(reply.status, path) => return true,
                Ok(_) => {}
                Err(_) => return true,
            }
        }
    }
    false
}

fn marked(reply: &HttpResult) -> bool {
    if reply.headers.contains_key("x-pingback")
        || reply
            .headers
            .get("link")
            .is_some_and(|l| l.contains("api.w.org"))
    {
        return true;
    }
    let body = reply.body.to_ascii_lowercase();
    // A "not found" page may name the path that was asked for, which holds a
    // mark itself: only a page that was served counts.
    reply.status != 404 && MARKS.iter().any(|m| body.contains(m))
}

/// A reply that hides what is there. `xmlrpc.php` and `wp-login.php` are often
/// forbidden on their own, so only the home page and the static file count.
fn unclear(status: u16, path: &str) -> bool {
    status >= 500 || status == 429 || (matches!(status, 401 | 403) && !path.ends_with(".php"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A server answering `body` with `status` on `path`, 404 elsewhere.
    async fn server(path: &'static str, status: u16, body: &'static str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let asked = request.split(' ').nth(1).unwrap_or("").to_string();
                    let (status, body) = if asked == path {
                        (status, body.to_string())
                    } else {
                        (404, format!("{asked} not found"))
                    };
                    let reply = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(reply.as_bytes()).await;
                });
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    async fn found(origin: &str) -> bool {
        AppGate::default()
            .has_wordpress(&HttpClients::default(), origin)
            .await
    }

    #[tokio::test]
    async fn wordpress_is_found_under_any_of_its_directories() {
        for (path, body) in [
            ("/", "<link href='/wp-content/themes/x/style.css'>"),
            (
                "/wordpress/",
                "<meta name=\"generator\" content=\"WordPress 6\">",
            ),
            ("/blog/wp-login.php", "<input id=\"wp-submit\">"),
            (
                "/wp/wp-includes/css/dashicons.min.css",
                "@font-face{font-family:dashicons}",
            ),
        ] {
            assert!(found(&server(path, 200, body).await).await, "{path}");
        }
    }

    #[tokio::test]
    async fn a_plain_site_has_none_and_a_404_echoing_the_path_does_not_count() {
        assert!(!found(&server("/", 200, "<p>It works</p>").await).await);
    }

    #[tokio::test]
    async fn a_target_that_hides_itself_is_given_the_benefit_of_the_doubt() {
        assert!(found(&server("/", 403, "denied").await).await);
        assert!(found(&server("/", 503, "busy").await).await);
        assert!(found("http://127.0.0.1:1").await);
    }

    #[test]
    fn only_wordpress_tags_are_gated() {
        let def = |tags: &str| -> TestDef {
            serde_saphyr::from_str(&format!(
                "uid: 00000000-0000-4000-8000-000000000000\nname: G\nseverity: info\ntags: {tags}\nsteps: []\n"
            ))
            .unwrap()
        };
        assert!(needs_wordpress(&def("[rce, wordpress-plugin]")));
        assert!(!needs_wordpress(&def("[joomla]")));
    }
}
