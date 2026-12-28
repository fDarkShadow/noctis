use crate::time::UtcTime;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::finding::Finding;

use super::request::ScanRequest;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Pending,
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanState {
    pub id: Uuid,
    pub status: ScanStatus,
    pub target: String,
    pub created_at: UtcTime,
    pub started_at: Option<UtcTime>,
    pub completed_at: Option<UtcTime>,
    pub total_tests: usize,
    pub completed_tests: usize,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook_url: Option<String>,
}

impl ScanState {
    pub fn new(id: Uuid, request: &ScanRequest) -> Self {
        let target = request.host.clone();
        Self {
            id,
            status: ScanStatus::Pending,
            target,
            created_at: UtcTime::now(),
            started_at: None,
            completed_at: None,
            total_tests: 0,
            completed_tests: 0,
            findings: Vec::new(),
            error: None,
            webhook_url: request.webhook_url.clone(),
        }
    }

    pub fn elapsed_ms(&self) -> Option<u64> {
        let start = self.started_at?;
        let end = self.completed_at.unwrap_or_else(UtcTime::now);
        Some(end.millis_since(start).max(0) as u64)
    }
}

// ── Summary (GET /scans, GET /scans/{id}) ─────────────────────────────────

#[derive(Debug, Serialize)]
pub struct ScanSummary {
    pub id: Uuid,
    pub status: ScanStatus,
    pub target: String,
    pub created_at: UtcTime,
    pub started_at: Option<UtcTime>,
    pub completed_at: Option<UtcTime>,
    pub elapsed_ms: Option<u64>,
    pub progress: Progress,
    pub findings_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Progress {
    pub total: usize,
    pub completed: usize,
}

impl From<&ScanState> for ScanSummary {
    fn from(s: &ScanState) -> Self {
        Self {
            id: s.id,
            status: s.status.clone(),
            target: s.target.clone(),
            created_at: s.created_at,
            started_at: s.started_at,
            completed_at: s.completed_at,
            elapsed_ms: s.elapsed_ms(),
            progress: Progress {
                total: s.total_tests,
                completed: s.completed_tests,
            },
            findings_count: s.findings.len(),
            error: s.error.clone(),
            webhook_url: s.webhook_url.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::request::ScanRequest;

    fn req(host: &str, port: u16) -> ScanRequest {
        use crate::scan::request::DiscoveredService;
        ScanRequest {
            host: host.to_string(),
            services: vec![DiscoveredService {
                port,
                service: "http".to_string(),
                protocol: "tcp".to_string(),
            }],
            tests: vec!["tests/".to_string()],
            concurrency: 5,
            webhook_url: None,
            oob: None,
            filters: None,
            allow_destructive: false,
            allow_bruteforce: false,
            skip_absent_apps: false,
            credentials: None,
            crawl: None,
        }
    }

    #[test]
    fn target_is_host() {
        let s = ScanState::new(Uuid::new_v4(), &req("10.0.0.1", 80));
        assert_eq!(s.target, "10.0.0.1");
    }

    #[test]
    fn initial_status_is_pending() {
        let s = ScanState::new(Uuid::new_v4(), &req("host", 80));
        assert_eq!(s.status, ScanStatus::Pending);
    }

    #[test]
    fn elapsed_ms_not_started_is_none() {
        let s = ScanState::new(Uuid::new_v4(), &req("host", 80));
        assert!(s.elapsed_ms().is_none());
    }

    #[test]
    fn elapsed_ms_with_completed() {
        let mut s = ScanState::new(Uuid::new_v4(), &req("host", 80));
        s.started_at = Some(UtcTime::now().minus_millis(1000));
        s.completed_at = Some(UtcTime::now());
        let ms = s.elapsed_ms().unwrap();
        assert!((990..=1100).contains(&ms), "expected ~1000ms, got {ms}");
    }

    #[test]
    fn elapsed_ms_running_uses_now() {
        let mut s = ScanState::new(Uuid::new_v4(), &req("host", 80));
        s.started_at = Some(UtcTime::now().minus_millis(500));
        assert!(s.elapsed_ms().unwrap() >= 400);
    }

    #[test]
    fn summary_progress_and_count() {
        let id = Uuid::new_v4();
        let mut s = ScanState::new(id, &req("host", 80));
        s.total_tests = 10;
        s.completed_tests = 4;
        let sum = ScanSummary::from(&s);
        assert_eq!(sum.id, id);
        assert_eq!(sum.progress.total, 10);
        assert_eq!(sum.progress.completed, 4);
        assert_eq!(sum.findings_count, 0);
    }

    #[test]
    fn status_serde_snake_case() {
        let s = serde_json::to_string(&ScanStatus::Completed).unwrap();
        assert_eq!(s, r#""completed""#);
    }

    #[test]
    fn state_and_summary_never_carry_credentials() {
        use crate::scan::request::Credentials;
        let mut r = req("host", 80);
        r.webhook_url = Some("http://hook.example/x".into());
        r.credentials = Some(Credentials {
            username: Some("admin-user".into()),
            password: Some("s3cr3t-pw".into()),
            token: Some("tok-xyz".into()),
        });
        let s = ScanState::new(Uuid::new_v4(), &r);
        let state_json = serde_json::to_string(&s).unwrap();
        let summary_json = serde_json::to_string(&ScanSummary::from(&s)).unwrap();
        let dbg = format!("{s:?} {:?}", ScanSummary::from(&s));
        for out in [&state_json, &summary_json, &dbg] {
            for secret in ["admin-user", "s3cr3t-pw", "tok-xyz", "credentials"] {
                assert!(
                    !out.contains(secret),
                    "a credential value leaked into state output"
                );
            }
        }
    }
}
