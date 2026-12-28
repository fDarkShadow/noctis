use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::severity::Severity;
use super::step::Step;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TestDef {
    /// Identifiant stable (UUID v4) — obligatoire dans le YAML.
    pub uid: Uuid,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub severity: Severity,
    #[serde(default = "default_confidence")]
    pub confidence_base: f32,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Detectors only (see [`crate::engine::gate`]): the tags of the tests that
    /// are skipped on a port where this one reports nothing.
    #[serde(default)]
    pub gates: Vec<String>,
    /// Detectors only: a test carrying one of these tags runs whatever `gates` says
    /// (it also targets something else).
    #[serde(default)]
    pub gates_except: Vec<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub references: Vec<String>,

    /// CVE identifiers this vulnerability corresponds to — zero, one, or many.
    #[serde(default)]
    pub cves: Vec<String>,
    #[serde(default)]
    pub cvss: Option<f32>,
    #[serde(default)]
    pub category: Option<String>,

    /// Service names this test applies to (e.g. ["http", "https"]).
    /// Empty = run against every discovered port (or the single --port if no discovery).
    #[serde(default)]
    pub services: Vec<String>,

    /// Well-known TCP ports this test also applies to, whatever service name the
    /// scanner gave them (nmap often reports TCP/8291 Winbox as `unknown`).
    /// A discovered port runs the test when its service is in `services`
    /// **or** its port is in `ports`. Ignored when `services` is empty (the
    /// test already runs on every port).
    #[serde(default)]
    pub ports: Vec<u16>,

    /// Authenticated feed: when `true` and the scan request carries no
    /// `credentials`, the feed is skipped (no task, no finding, debug log).
    #[serde(default)]
    pub requires_credentials: bool,

    #[serde(default)]
    pub includes: Vec<String>,
    #[serde(default)]
    pub vars: IndexMap<String, serde_json::Value>,

    pub steps: Vec<Step>,
}

fn default_confidence() -> f32 {
    0.75
}

/// The fields that decide whether a scan runs a test, and on which ports.
/// The feed index ([`crate::loader::cache`]) keeps only these, so a selection
/// rule can read nothing else: a new criterion needs its field added here.
#[derive(Debug, Clone)]
pub struct FeedMeta {
    pub uid: Uuid,
    pub name: String,
    pub cves: Vec<String>,
    pub category: Option<String>,
    pub tags: Vec<String>,
    pub services: Vec<String>,
    pub ports: Vec<u16>,
    pub requires_credentials: bool,
}

impl From<&TestDef> for FeedMeta {
    fn from(d: &TestDef) -> Self {
        Self {
            uid: d.uid,
            name: d.name.clone(),
            cves: d.cves.clone(),
            category: d.category.clone(),
            tags: d.tags.clone(),
            services: d.services.clone(),
            ports: d.ports.clone(),
            requires_credentials: d.requires_credentials,
        }
    }
}

/// Read access to the selection fields, shared by a loaded [`TestDef`] and its
/// [`FeedMeta`] so both go through the same rules.
pub trait Selectable {
    fn uid(&self) -> Uuid;
    fn name(&self) -> &str;
    fn cves(&self) -> &[String];
    fn category(&self) -> Option<&str>;
    fn tags(&self) -> &[String];
    fn services(&self) -> &[String];
    fn ports(&self) -> &[u16];
    fn requires_credentials(&self) -> bool;
}

macro_rules! selectable {
    ($t:ty) => {
        impl Selectable for $t {
            fn uid(&self) -> Uuid {
                self.uid
            }
            fn name(&self) -> &str {
                &self.name
            }
            fn cves(&self) -> &[String] {
                &self.cves
            }
            fn category(&self) -> Option<&str> {
                self.category.as_deref()
            }
            fn tags(&self) -> &[String] {
                &self.tags
            }
            fn services(&self) -> &[String] {
                &self.services
            }
            fn ports(&self) -> &[u16] {
                &self.ports
            }
            fn requires_credentials(&self) -> bool {
                self.requires_credentials
            }
        }
    };
}
selectable!(TestDef);
selectable!(FeedMeta);
