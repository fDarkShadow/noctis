use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use crate::time::UtcTime;
use tokio::sync::{RwLock, Semaphore};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::api::webhook;
use crate::engine::runner::skip_for_missing_credentials;
use crate::engine::Runner;
use crate::error::Result;
use crate::loader;
use crate::loader::cache::FeedCache;
use crate::model::finding::Finding;
use crate::model::test_def::{Selectable, TestDef};
use crate::oob::OobServer;
use crate::scan::request::{skip_bruteforce, skip_destructive, ScanRequest};

use super::{OobConfig, ScanState, ScanStatus, ScanSummary};

pub type SharedState = Arc<RwLock<ScanState>>;

pub struct ScanManager {
    scans: Arc<RwLock<HashMap<Uuid, SharedState>>>,
    daemon_oob: Option<Arc<OobServer>>,
    webhook_client: reqwest::Client,
    /// Fallback root for relative `tests` entries (`noctis feeds update`).
    feeds_dir: Option<PathBuf>,
    /// Feed index and loaded definitions, shared by all scans.
    feeds: FeedCache,
}

impl ScanManager {
    pub fn new(daemon_oob: Option<Arc<OobServer>>, feeds_dir: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            scans: Arc::new(RwLock::new(HashMap::new())),
            daemon_oob,
            webhook_client: reqwest::Client::new(),
            feeds_dir,
            feeds: FeedCache::default(),
        })
    }

    /// Submit a scan and return its UUID immediately. Execution is async.
    pub async fn submit(self: Arc<Self>, request: ScanRequest) -> Result<Uuid> {
        let id = Uuid::new_v4();
        tracing::info!(
            scan = %id,
            host = %request.host,
            services = request.services.len(),
            tests = request.tests.len(),
            credentials = request.credentials.is_some(),
            "scan submitted"
        );
        let state = Arc::new(RwLock::new(ScanState::new(id, &request)));

        self.scans.write().await.insert(id, state.clone());

        let manager = self.clone();
        tokio::spawn(async move {
            if let Err(e) = manager.execute(id, request, state.clone()).await {
                let mut s = state.write().await;
                s.status = ScanStatus::Failed;
                s.error = Some(e.to_string());
                s.completed_at = Some(UtcTime::now());
                let wh = s.webhook_url.clone();
                let summary = ScanSummary::from(&*s);
                drop(s);
                if let Some(url) = wh {
                    webhook::send(&manager.webhook_client, &url, "scan.failed", &summary).await;
                }
            }
        });

        Ok(id)
    }

    /// Get a summary of a single scan.
    pub async fn get(&self, id: Uuid) -> Option<ScanSummary> {
        let state = {
            let scans = self.scans.read().await;
            scans.get(&id)?.clone()
        };
        let guard = state.read().await;
        let summary = ScanSummary::from(&*guard);
        drop(guard);
        Some(summary)
    }

    /// List summaries of all scans, newest first.
    pub async fn list(&self) -> Vec<ScanSummary> {
        let states: Vec<SharedState> = {
            let scans = self.scans.read().await;
            scans.values().cloned().collect()
        };
        let mut summaries = Vec::with_capacity(states.len());
        for state in states {
            summaries.push(ScanSummary::from(&*state.read().await));
        }
        summaries.sort_by_key(|s| std::cmp::Reverse(s.created_at));
        summaries
    }

    /// Get findings for a scan.
    pub async fn findings(&self, id: Uuid) -> Option<Vec<Finding>> {
        let state = {
            let scans = self.scans.read().await;
            scans.get(&id)?.clone()
        };
        let guard = state.read().await;
        let findings = guard.findings.clone();
        drop(guard);
        Some(findings)
    }

    /// Cancel a scan (marks as cancelled; in-flight tests finish naturally).
    pub async fn cancel(&self, id: Uuid) -> bool {
        let state = {
            let scans = self.scans.read().await;
            match scans.get(&id) {
                Some(s) => s.clone(),
                None => return false,
            }
        };
        let mut s = state.write().await;
        if matches!(s.status, ScanStatus::Pending | ScanStatus::Running) {
            s.status = ScanStatus::Cancelled;
            s.completed_at = Some(UtcTime::now());
            true
        } else {
            false
        }
    }

    // ── Internal execution ────────────────────────────────────────────────

    async fn execute(&self, id: Uuid, request: ScanRequest, state: SharedState) -> Result<()> {
        let paths = loader::resolve_test_paths(&request.tests, self.feeds_dir.as_deref())?;

        let filters = request.filters.clone().unwrap_or_default();
        let has_credentials = request.credentials.is_some();

        // Only the tests this scan runs are loaded: the others are ruled out
        // from the index, without reading their file again.
        let mut defs_count = 0;
        // The tasks of one test share its definition instead of holding a copy each.
        let mut tasks: Vec<(Arc<TestDef>, u16, String)> = Vec::new();
        for path in &paths {
            let loaded = self.feeds.load_if(path, |meta| {
                if filters.is_excluded(meta) {
                    tracing::debug!(test = %meta.uid, "excluded by filter");
                    false
                } else if skip_destructive(meta, request.allow_destructive) {
                    tracing::debug!(test = %meta.uid, "destructive, not allowed — skipped");
                    false
                } else if skip_bruteforce(meta, request.allow_bruteforce) {
                    tracing::debug!(test = %meta.uid, "brute force, not allowed — skipped");
                    false
                } else if skip_for_missing_credentials(meta, has_credentials) {
                    // Authenticated feed without credentials: no task is created.
                    false
                } else {
                    !matched_services(meta, &request).is_empty()
                }
            });
            match loaded {
                // A detector only selects tests: it is never one, even under `tests`.
                Ok(Some(def)) if !def.gates.is_empty() => {}
                Ok(Some(def)) => {
                    defs_count += 1;
                    // Expand to one task per matched (port, service_name).
                    for (port, svc) in matched_services(def.as_ref(), &request) {
                        tasks.push((Arc::clone(&def), port, svc));
                    }
                }
                Ok(None) => {}
                Err(e) => tracing::warn!(path = %path.display(), "skipping: {e}"),
            }
        }

        let total = tasks.len();

        tracing::info!(
            scan = %id,
            host = %request.host,
            defs = defs_count,
            tasks = total,
            "scan starting"
        );

        {
            let mut s = state.write().await;
            s.status = ScanStatus::Running;
            s.started_at = Some(UtcTime::now());
            s.total_tests = total;
        }

        let oob = self.resolve_oob(&request.oob).await?;
        let webhook_url = request.webhook_url.clone();
        let client = self.webhook_client.clone();

        // scan.started
        {
            let summary = ScanSummary::from(&*state.read().await);
            if let Some(ref url) = webhook_url {
                webhook::send(&client, url, "scan.started", &summary).await;
            }
        }

        let runner = Arc::new(
            Runner::new(oob)
                .with_credentials(request.credentials.clone())
                .with_crawl(request.crawl.clone().unwrap_or_default())
                .with_services(request.services.clone())
                .with_detectors(self.load_detectors(&request.detectors)),
        );
        let semaphore = Arc::new(Semaphore::new(request.concurrency));
        let cancel = CancellationToken::new();
        let host = Arc::new(request.host.clone());

        let mut handles = Vec::with_capacity(total);

        for (def, port, svc) in tasks {
            let runner = runner.clone();
            let sem = semaphore.clone();
            let host = host.clone();
            let state = state.clone();
            let cancel = cancel.clone();
            let client = client.clone();
            let wh = webhook_url.clone();

            let handle = tokio::spawn(async move {
                let _permit = sem.acquire().await.expect("semaphore never closed");

                if cancel.is_cancelled() {
                    return;
                }
                {
                    let s = state.read().await;
                    if s.status == ScanStatus::Cancelled {
                        cancel.cancel();
                        return;
                    }
                }

                let findings = match runner.run(&def, host.as_str(), Some(port), &svc).await {
                    Ok(f) => f,
                    Err(e) => {
                        tracing::warn!(test = %def.uid, name = %def.name, "test error: {e}");
                        vec![]
                    }
                };

                let summary = {
                    let mut s = state.write().await;
                    s.findings.extend(findings);
                    s.completed_tests += 1;
                    ScanSummary::from(&*s)
                };

                if let Some(ref url) = wh {
                    webhook::send(&client, url, "scan.progress", &summary).await;
                }
            });

            handles.push(handle);
        }

        for handle in handles {
            let _ = handle.await;
        }

        // Final state
        let (summary, wh) = {
            let mut s = state.write().await;
            if s.status != ScanStatus::Cancelled {
                s.status = ScanStatus::Completed;
            }
            s.completed_at = Some(UtcTime::now());
            let wh = s.webhook_url.clone();
            (ScanSummary::from(&*s), wh)
        };

        if let Some(ref url) = wh {
            let event = if summary.status == ScanStatus::Completed {
                "scan.completed"
            } else {
                "scan.cancelled"
            };
            webhook::send(&client, url, event, &summary).await;
        }

        tracing::info!(scan = %id, status = ?summary.status, findings = summary.findings_count, "scan finished");
        Ok(())
    }

    /// A detector only saves time: one that does not load is left out, and the
    /// tests it would have gated all run.
    fn load_detectors(&self, patterns: &[String]) -> Vec<Arc<TestDef>> {
        let load = || -> Result<Vec<Arc<TestDef>>> {
            let mut detectors = Vec::new();
            for path in loader::resolve_test_paths(patterns, self.feeds_dir.as_deref())? {
                detectors.extend(self.feeds.load_if(&path, |_| true)?);
            }
            Ok(detectors)
        };
        load().unwrap_or_else(|e| {
            tracing::warn!(error = %e, "detectors not loaded: no test is skipped");
            Vec::new()
        })
    }

    async fn resolve_oob(&self, cfg: &Option<OobConfig>) -> Result<Option<Arc<OobServer>>> {
        match cfg {
            Some(c) if c.enabled => {
                // Reuse the daemon OOB server if it is already running on the same port.
                // Starting a second listener on the same port would fail with EADDRINUSE.
                if let Some(ref daemon) = self.daemon_oob {
                    if daemon.port == c.port {
                        return Ok(Some(daemon.clone()));
                    }
                }
                let srv = OobServer::new(c.host.clone(), c.port);
                srv.clone().start().await?;
                Ok(Some(srv))
            }
            _ => Ok(self.daemon_oob.clone()),
        }
    }
}

/// Return (port, service_name) pairs on which `def` should run.
///
/// Rules:
/// - `def.services` empty: run on every discovered (port, service).
/// - `def.services` non-empty: only entries whose service name matches, or
///   whose TCP port is listed in `def.ports` (whatever its service name; a
///   UDP entry never matches by port, the feed's steps would speak TCP). Each
///   discovered entry yields at most one pair, so a port matching both rules
///   still runs the test once.
fn matched_services(def: &impl Selectable, request: &ScanRequest) -> Vec<(u16, String)> {
    if def.services().is_empty() {
        return request
            .services
            .iter()
            .map(|s| (s.port, s.service.clone()))
            .collect();
    }
    request
        .services
        .iter()
        .filter(|s| {
            def.services().contains(&s.service)
                || (s.protocol.eq_ignore_ascii_case("tcp") && def.ports().contains(&s.port))
        })
        .map(|s| (s.port, s.service.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::request::{Credentials, DiscoveredService};

    /// Write a one-step feed (`requires_credentials: true`) to a fresh temp dir.
    fn cred_feed() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("noctis-cred-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("auth.yaml");
        std::fs::write(
            &path,
            format!(
                "uid: {}\nname: Auth\nseverity: info\nrequires_credentials: true\n\
                 services: [http]\nsteps:\n  - id: s\n    action: set_var\n    \
                 var_name: x\n    var_value: true\n",
                Uuid::new_v4()
            ),
        )
        .unwrap();
        path
    }

    async fn run_scan(credentials: Option<Credentials>) -> ScanSummary {
        let path = cred_feed();
        let req = ScanRequest {
            host: "127.0.0.1".into(),
            services: vec![DiscoveredService {
                port: 1,
                service: "http".into(),
                protocol: "tcp".into(),
            }],
            tests: vec![path.to_string_lossy().into_owned()],
            concurrency: 1,
            webhook_url: None,
            oob: None,
            filters: None,
            allow_destructive: false,
            allow_bruteforce: false,
            detectors: Vec::new(),
            credentials,
            crawl: None,
        };
        let mgr = ScanManager::new(None, None);
        let id = mgr.clone().submit(req).await.unwrap();
        for _ in 0..200 {
            let s = mgr.get(id).await.unwrap();
            if matches!(s.status, ScanStatus::Completed | ScanStatus::Failed) {
                let _ = std::fs::remove_dir_all(path.parent().unwrap());
                return s;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("scan did not finish");
    }

    fn svc(port: u16, service: &str) -> DiscoveredService {
        DiscoveredService {
            port,
            service: service.into(),
            protocol: "tcp".into(),
        }
    }

    fn match_def(yaml_extra: &str, services: Vec<DiscoveredService>) -> Vec<(u16, String)> {
        let def: TestDef = serde_saphyr::from_str(&format!(
            "uid: {}\nname: M\nseverity: info\n{yaml_extra}\nsteps: []\n",
            Uuid::new_v4()
        ))
        .unwrap();
        let req = ScanRequest {
            host: "127.0.0.1".into(),
            services,
            tests: vec![],
            concurrency: 1,
            webhook_url: None,
            oob: None,
            filters: None,
            allow_destructive: false,
            allow_bruteforce: false,
            detectors: Vec::new(),
            credentials: None,
            crawl: None,
        };
        matched_services(&def, &req)
    }

    #[test]
    fn ports_match_whatever_the_service_name() {
        let got = match_def(
            "services: [winbox]\nports: [8291]",
            vec![svc(8291, "unknown"), svc(80, "http"), svc(9000, "winbox")],
        );
        assert_eq!(got, vec![(8291, "unknown".into()), (9000, "winbox".into())]);
    }

    #[test]
    fn ports_match_tcp_entries_only() {
        let mut udp = svc(8291, "unknown");
        udp.protocol = "udp".into();
        let got = match_def("services: [winbox]\nports: [8291]", vec![udp]);
        assert!(got.is_empty());
    }

    #[test]
    fn port_matching_both_rules_yields_one_task() {
        let got = match_def(
            "services: [winbox]\nports: [8291]",
            vec![svc(8291, "winbox")],
        );
        assert_eq!(got, vec![(8291, "winbox".into())]);
    }

    #[test]
    fn no_ports_keeps_service_name_matching() {
        let got = match_def(
            "services: [http]",
            vec![svc(8291, "unknown"), svc(8080, "http")],
        );
        assert_eq!(got, vec![(8080, "http".into())]);
    }

    #[test]
    fn empty_services_still_runs_everywhere() {
        let got = match_def(
            "services: []\nports: [8291]",
            vec![svc(1, "a"), svc(2, "b")],
        );
        assert_eq!(got, vec![(1, "a".into()), (2, "b".into())]);
    }

    async fn finished(mgr: &Arc<ScanManager>, req: &ScanRequest) -> ScanSummary {
        let id = mgr.clone().submit(req.clone()).await.unwrap();
        for _ in 0..500 {
            let s = mgr.get(id).await.unwrap();
            if matches!(s.status, ScanStatus::Completed | ScanStatus::Failed) {
                return s;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("scan did not finish");
    }

    /// One manager serves many scans: the index must follow each request and
    /// each change on disk.
    #[tokio::test]
    async fn successive_scans_follow_their_request_and_the_disk() {
        let dir = std::env::temp_dir().join(format!("noctis-index-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let feed = |name: &str, extra: &str| {
            std::fs::write(
                dir.join(name),
                format!(
                    "uid: {}\nname: {name}\nseverity: info\n{extra}\nsteps: []\n",
                    Uuid::new_v4()
                ),
            )
            .unwrap();
        };
        feed("web.yaml", "services: [http]");
        feed("ssh.yaml", "services: [ssh]");
        feed("write.yaml", "services: [ssh]\ntags: [destructive]");

        let mgr = ScanManager::new(None, None);
        let mut req = ScanRequest {
            host: "127.0.0.1".into(),
            services: vec![svc(1, "http")],
            tests: vec![dir.to_string_lossy().into_owned()],
            concurrency: 2,
            webhook_url: None,
            oob: None,
            filters: None,
            allow_destructive: false,
            allow_bruteforce: false,
            detectors: Vec::new(),
            credentials: None,
            crawl: None,
        };
        assert_eq!(finished(&mgr, &req).await.progress.total, 1);
        // Feeds left out of the first scan are still there for the next ones.
        req.services = vec![svc(2, "ssh")];
        assert_eq!(finished(&mgr, &req).await.progress.total, 1);
        req.allow_destructive = true;
        req.services = vec![svc(1, "http"), svc(2, "ssh"), svc(3, "ssh")];
        assert_eq!(finished(&mgr, &req).await.progress.total, 5);
        // Concurrent scans share the index.
        let (a, b) = tokio::join!(finished(&mgr, &req), finished(&mgr, &req));
        assert_eq!((a.progress.total, b.progress.total), (5, 5));

        feed("web.yaml", "services: [ssh]");
        feed("new.yaml", "services: [http]");
        std::fs::remove_file(dir.join("write.yaml")).unwrap();
        // web + ssh on both ssh ports, new on http.
        assert_eq!(finished(&mgr, &req).await.progress.total, 5);
        req.services = vec![svc(1, "http")];
        assert_eq!(finished(&mgr, &req).await.progress.total, 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The shipped brute force feed creates no task unless the request opts in.
    #[tokio::test]
    async fn bruteforce_feed_needs_the_opt_in() {
        let feed = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vulnerabilities/general/ssh-bruteforce.yaml"
        );
        let mgr = ScanManager::new(None, None);
        let mut req: ScanRequest = serde_json::from_value(serde_json::json!({
            "host": "127.0.0.1",
            "services": [{"port": 1, "service": "ssh"}],
            "tests": [feed],
        }))
        .unwrap();
        assert_eq!(finished(&mgr, &req).await.progress.total, 0);
        req.allow_bruteforce = true;
        assert_eq!(finished(&mgr, &req).await.progress.total, 1);
    }

    #[tokio::test]
    async fn authenticated_feed_without_credentials_creates_no_task() {
        let s = run_scan(None).await;
        assert_eq!(s.status, ScanStatus::Completed);
        assert_eq!(s.progress.total, 0);
        assert_eq!(s.findings_count, 0);
    }

    #[tokio::test]
    async fn authenticated_feed_with_credentials_runs() {
        let s = run_scan(Some(Credentials {
            username: Some("admin".into()),
            password: Some("pw".into()),
            token: None,
        }))
        .await;
        assert_eq!(s.status, ScanStatus::Completed);
        assert_eq!(s.progress.total, 1);
        assert_eq!(s.progress.completed, 1);
    }
}
