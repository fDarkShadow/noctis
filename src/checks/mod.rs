pub mod dialogue;
pub mod http;
pub mod legacy_tls;
pub mod raw_socket;
pub mod snmp;
pub mod ssh;
pub mod synscan;
pub mod synttl;
pub mod tcp;
pub mod tls;
pub mod udp;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchResult {
    pub matched: bool,
    pub captures: Vec<String>,
}
