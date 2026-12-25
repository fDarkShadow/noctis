//! One greeting read per port and scan.
//!
//! Many tests only listen: they connect, read what the server says unprompted
//! and judge that (a version check on a protocol greeting, whatever the
//! protocol). Each such read waits for the server to fall silent, so a port
//! with hundreds of those tests spends minutes re-reading the same bytes. For
//! those tests the first greeting read on a port is shared with the others.
//!
//! Nothing here is specific to a protocol or a service.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio::sync::OnceCell;

use crate::error::Result;
use crate::model::step::Step;
use crate::model::test_def::TestDef;

/// What one greeting read depends on. `action` is part of it because each
/// action ends the read on its own rule and stores its own result shape.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    pub action: &'static str,
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

/// The scan's shared greetings: `None` when the first read got no greeting.
#[derive(Default)]
pub struct GreetingCache {
    cells: Mutex<HashMap<Key, Arc<OnceCell<Option<Value>>>>>,
}

impl GreetingCache {
    /// The step result for `key`: read by the first caller while the others
    /// wait for it. Only a result carrying a greeting is shared — after a
    /// failed or silent first read every caller reads for itself, side by side.
    pub async fn get_or_read<F, Fut>(&self, key: Key, read: F) -> Result<Value>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Value>>,
    {
        let cell = {
            let mut cells = self.cells.lock().expect("greeting cache lock");
            cells.entry(key).or_default().clone()
        };
        let mut read = Some(read);
        let mut own = None;
        let shared = cell
            .get_or_init(|| async {
                let result = (read.take().expect("read once"))().await;
                let shared = result.as_ref().ok().filter(|v| has_greeting(v)).cloned();
                own = Some(result);
                shared
            })
            .await;
        match (own, shared) {
            (Some(result), _) => result,
            (None, Some(value)) => Ok(value.clone()),
            (None, None) => (read.take().expect("read once"))().await,
        }
    }
}

fn has_greeting(result: &Value) -> bool {
    result["banner"].as_str().is_some_and(|b| !b.is_empty())
}

/// `true` when the whole test is one greeting read: a single step touches the
/// network (`tcp_close` aside), it sends nothing and it is not looped.
///
/// A test that sends anything, or looks at the port twice (before and after an
/// action, say), always reads for itself: a shared greeting could describe a
/// state of the server that no longer holds.
pub fn only_listens(def: &TestDef) -> bool {
    let mut network = def.steps.iter().filter(|s| {
        !matches!(
            s.action.as_str(),
            "set_var" | "script" | "match" | "tcp_close"
        )
    });
    let (Some(step), None) = (network.next(), network.next()) else {
        return false;
    };
    reads_greeting_only(step) && def.steps.iter().all(|s| s.loop_cfg.is_none())
}

fn reads_greeting_only(step: &Step) -> bool {
    match step.action.as_str() {
        "tcp_connect" => step.send.is_none(),
        "tcp_open" => {
            step.read_banner.unwrap_or(false) && !step.reserved_source_port.unwrap_or(false)
        }
        "tcp_dialogue" => {
            step.read_banner.unwrap_or(true) && step.commands.is_empty() && step.send_hex.is_none()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::NoctisError;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn def(steps: &str) -> TestDef {
        serde_saphyr::from_str(&format!(
            "uid: 00000000-0000-4000-8000-000000000000\nname: G\nseverity: info\nsteps:\n{steps}"
        ))
        .unwrap()
    }

    #[test]
    fn only_listens_accepts_a_single_greeting_read() {
        for steps in [
            "  - {id: a, action: tcp_open, read_banner: true}\n  - {id: c, action: tcp_close}\n",
            "  - {id: v, action: set_var, var_name: x, var_value: 1}\n  - {id: a, action: tcp_connect}\n",
            "  - {id: a, action: tcp_dialogue}\n  - {id: s, action: script, code: '1'}\n",
        ] {
            assert!(only_listens(&def(steps)), "{steps}");
        }
    }

    #[test]
    fn only_listens_rejects_anything_that_sends_or_looks_twice() {
        for steps in [
            "  - {id: a, action: tcp_connect, send: x}\n",
            "  - {id: a, action: tcp_open}\n",
            "  - {id: a, action: tcp_open, read_banner: true, reserved_source_port: true}\n",
            "  - {id: a, action: tcp_dialogue, commands: [QUIT]}\n",
            "  - {id: a, action: tcp_open, read_banner: true}\n  - {id: b, action: tcp_send, send: x}\n",
            "  - {id: a, action: tcp_connect}\n  - {id: b, action: tcp_connect}\n",
            "  - {id: a, action: tcp_connect, loop: {var: i, count: 2}}\n",
            "  - {id: a, action: http_request, path: /}\n",
        ] {
            assert!(!only_listens(&def(steps)), "{steps}");
        }
    }

    fn key() -> Key {
        Key {
            action: "tcp_connect",
            host: "h".into(),
            port: 1,
            tls: false,
        }
    }

    async fn read(cache: &GreetingCache, reads: &AtomicUsize, result: Value) -> Value {
        cache
            .get_or_read(key(), || async move {
                reads.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                Ok(result)
            })
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_greeting_is_read_once_for_concurrent_callers() {
        let (cache, reads) = (GreetingCache::default(), AtomicUsize::new(0));
        let hello = || json!({"connected": true, "banner": "220 hi"});
        let (a, b) = tokio::join!(read(&cache, &reads, hello()), read(&cache, &reads, hello()));
        let c = read(&cache, &reads, hello()).await;
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert_eq!((&a, &b), (&c, &c));
    }

    #[tokio::test]
    async fn silence_and_errors_are_not_shared() {
        let (cache, reads) = (GreetingCache::default(), AtomicUsize::new(0));
        let silent = json!({"connected": true, "banner": null});
        tokio::join!(
            read(&cache, &reads, silent.clone()),
            read(&cache, &reads, silent.clone())
        );
        assert_eq!(reads.load(Ordering::SeqCst), 2);

        let cache = GreetingCache::default();
        let first = cache
            .get_or_read(key(), || async { Err(NoctisError::Tcp("refused".into())) })
            .await;
        assert!(first.is_err());
        let next = read(&cache, &reads, json!({"banner": "up"})).await;
        assert_eq!(next["banner"], "up");
    }

    /// End to end: listen-only tests share one connection, a test that goes on
    /// talking opens its own.
    #[tokio::test]
    async fn a_scan_connects_once_for_the_tests_that_only_listen() {
        use crate::engine::Runner;
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let _ = socket.write_all(b"220 ready\r\n").await;
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                    drop(socket);
                });
            }
        });

        let listens =
            "  - {id: a, action: tcp_open, port: '{{port}}', read_banner: true, store_as: g}\n  \
             - {id: m, action: match, source: g.banner, pattern: ready, \
             on_match: {finding: {title: t, qod: 70}}}\n";
        let talks =
            format!("{listens}  - {{id: s, action: tcp_send, send: QUIT, timeout_secs: 1}}\n");
        let runner = Runner::new(None);
        for (steps, connections) in [(listens, 1), (listens, 1), (&talks, 2)] {
            let findings = runner
                .run(&def(steps), "127.0.0.1", Some(port), "ftp")
                .await
                .unwrap();
            assert_eq!(findings.len(), 1, "{steps}");
            assert_eq!(accepted.load(Ordering::SeqCst), connections, "{steps}");
        }
    }
}
