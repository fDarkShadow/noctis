//! Detectors: leave out the tests of something that is not there.
//!
//! A detector is an ordinary YAML test that also says which tests it speaks
//! for (`gates:`, a list of tags). A scan that asks for it (`detectors` of the
//! request) runs it once per port, before the first test carrying one of those
//! tags. No finding means "not there": those tests are skipped on that port.
//! What to look for, and what to make of a port that hides, is all written in
//! the detector; the engine knows no application. `gates_except:` names the tags
//! of tests that run anyway, those that also target something else.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::OnceCell;
use uuid::Uuid;

use crate::model::test_def::TestDef;

type Key = (Uuid, u16, String);

/// The scan's detectors and what they found.
#[derive(Default)]
pub struct Gate {
    detectors: Vec<Arc<TestDef>>,
    found: Mutex<HashMap<Key, Arc<OnceCell<bool>>>>,
}

impl Gate {
    pub fn new(detectors: Vec<Arc<TestDef>>) -> Self {
        Self {
            detectors,
            found: Mutex::default(),
        }
    }

    /// The detectors that speak for `def` on a port of `service`.
    pub fn detectors_for<'a>(
        &'a self,
        def: &'a TestDef,
        service: &'a str,
    ) -> impl Iterator<Item = &'a Arc<TestDef>> + 'a {
        self.detectors.iter().filter(move |d| {
            (d.services.is_empty() || d.services.iter().any(|s| s == service))
                && d.gates.iter().any(|tag| def.tags.contains(tag))
                && !d.gates_except.iter().any(|tag| def.tags.contains(tag))
        })
    }

    /// Where the answer of `detector` for this port is kept: the first caller
    /// fills it while the others wait.
    pub fn answer(&self, detector: &TestDef, port: u16, service: &str) -> Arc<OnceCell<bool>> {
        let mut found = self.found.lock().unwrap_or_else(PoisonError::into_inner);
        found
            .entry((detector.uid, port, service.to_string()))
            .or_default()
            .clone()
    }
}
