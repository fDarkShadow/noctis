//! Generic UDP probe: send an optional payload to a UDP port and capture the
//! reply. Covers request/response UDP services (DNS, NTP, NetBIOS, SIP,
//! memcached-UDP, SSDP…) where the feed supplies the payload and matches the reply.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::error::{NoctisError, Result};

const MAX_REPLY_BYTES: usize = 65_535;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdpResult {
    pub responded: bool,
    /// Reply rendered as text when printable, else hex.
    pub response: Option<String>,
    /// Reply as lowercase hex (always, when any bytes arrived).
    pub response_hex: Option<String>,
    pub length: usize,
    pub duration_ms: u64,
    /// Local UDP port the probe was sent from (the requested `source_port` when it could be bound).
    pub local_port: u16,
}

/// Decode a hex string ("deadbeef", whitespace/`:` ignored) into bytes.
pub fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    if !cleaned.len().is_multiple_of(2) {
        return Err(NoctisError::Tcp("hex payload has odd length".into()));
    }
    (0..cleaned.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&cleaned[i..i + 2], 16).map_err(|_| {
                NoctisError::Tcp(format!("bad hex in payload: {}", &cleaned[i..i + 2]))
            })
        })
        .collect()
}

async fn bind_ephemeral() -> Result<UdpSocket> {
    UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| NoctisError::Tcp(format!("udp bind: {e}")))
}

fn render(bytes: &[u8]) -> String {
    if bytes
        .iter()
        .all(|&b| b == 0x09 || b == 0x0a || b == 0x0d || (0x20..0x7f).contains(&b))
    {
        String::from_utf8_lossy(bytes).trim_end().to_string()
    } else {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Wait for the fixed source port `port`, held until the reply is read. `None` after
/// 60 s of waiting: the probe then goes on and may fall back to an ephemeral port.
async fn port_turn(port: u16) -> Option<tokio::sync::OwnedMutexGuard<()>> {
    static PORTS: OnceLock<Mutex<HashMap<u16, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let lock = PORTS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(port)
        .or_default()
        .clone();
    timeout(Duration::from_secs(60), lock.lock_owned())
        .await
        .ok()
}

/// `source_port`: bind the local end to this port first (services that only answer
/// a fixed client port, e.g. DHCP 68); falls back to an ephemeral port when it
/// cannot be bound (privileged port without root, already in use). Probes of this
/// process that want the same port take turns.
pub async fn probe(
    host: &str,
    port: u16,
    payload: &[u8],
    timeout_secs: u64,
    source_port: Option<u16>,
) -> Result<UdpResult> {
    // 0 means "any port", same as no option.
    let source_port = source_port.filter(|p| *p != 0);
    let _turn = match source_port {
        Some(sp) => port_turn(sp).await,
        None => None,
    };
    let start = std::time::Instant::now();
    let budget = Duration::from_secs(timeout_secs.max(1));

    let sock = match source_port {
        Some(sp) => match UdpSocket::bind(("0.0.0.0", sp)).await {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!(
                    source_port = sp,
                    "udp source port unavailable ({e}), using an ephemeral port"
                );
                bind_ephemeral().await?
            }
        },
        None => bind_ephemeral().await?,
    };
    let local_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    let target = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| NoctisError::Tcp(format!("udp resolve {host}:{port}: {e}")))?
        .find(|a| a.is_ipv4())
        .ok_or_else(|| NoctisError::Tcp(format!("udp resolve {host}:{port}: no IPv4 address")))?;

    sock.send_to(payload, target)
        .await
        .map_err(|e| NoctisError::Tcp(format!("udp send: {e}")))?;

    // Unconnected socket: a reply from the target IP on any port is accepted
    // (DHCP servers answer from 67 to our fixed port; others may differ).
    let mut buf = vec![0u8; 4096];
    let recv = async {
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, peer)) if peer.ip() == target.ip() => return n,
                Ok(_) => continue,
                Err(_) => return 0,
            }
        }
    };
    let result = match timeout(budget, recv).await {
        Ok(n) if n > 0 => {
            let n = n.min(MAX_REPLY_BYTES);
            let bytes = &buf[..n];
            UdpResult {
                responded: true,
                response: Some(render(bytes)),
                response_hex: Some(bytes.iter().map(|b| format!("{b:02x}")).collect()),
                length: n,
                duration_ms: start.elapsed().as_millis() as u64,
                local_port,
            }
        }
        _ => UdpResult {
            responded: false,
            response: None,
            response_hex: None,
            length: 0,
            duration_ms: start.elapsed().as_millis() as u64,
            local_port,
        },
    };
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_decode_ok_and_errors() {
        assert_eq!(
            decode_hex("deadbeef").unwrap(),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        assert_eq!(decode_hex("de ad:be").unwrap(), vec![0xde, 0xad, 0xbe]);
        assert!(decode_hex("abc").is_err()); // odd length
        assert!(decode_hex("zz").is_err()); // bad digit
    }

    #[test]
    fn render_text_vs_hex() {
        assert_eq!(render(b"PONG"), "PONG");
        assert_eq!(render(&[0x00, 0xff]), "00ff");
    }

    #[tokio::test]
    async fn probe_gets_echo_reply() {
        // In-process UDP echo server.
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 1024];
            if let Ok((n, peer)) = server.recv_from(&mut b).await {
                let _ = server.send_to(&b[..n], peer).await;
            }
        });

        let r = probe(&addr.ip().to_string(), addr.port(), b"ping", 3, None)
            .await
            .unwrap();
        assert!(r.responded);
        assert_eq!(r.response.as_deref(), Some("ping"));
        assert_eq!(r.length, 4);
    }

    /// Free UDP port on loopback (bound then released).
    async fn free_udp_port() -> u16 {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.local_addr().unwrap().port()
    }

    /// Server that answers only a client sending from `want` (like a DHCP server → port 68).
    async fn spawn_fixed_port_server(want: u16) -> u16 {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut b = [0u8; 1024];
            while let Ok((n, peer)) = server.recv_from(&mut b).await {
                if peer.port() == want {
                    let _ = server.send_to(&b[..n], peer).await;
                }
            }
        });
        port
    }

    #[tokio::test]
    async fn source_port_is_used() {
        let want = free_udp_port().await;
        let srv = spawn_fixed_port_server(want).await;
        let r = probe("127.0.0.1", srv, b"dhcp", 3, Some(want))
            .await
            .unwrap();
        assert!(r.responded);
        assert_eq!(r.local_port, want);
    }

    #[tokio::test]
    async fn without_source_port_fixed_port_server_stays_silent() {
        let want = free_udp_port().await;
        let srv = spawn_fixed_port_server(want).await;
        let r = probe("127.0.0.1", srv, b"dhcp", 1, None).await.unwrap();
        assert!(!r.responded);
        assert_ne!(r.local_port, want);
    }

    #[tokio::test]
    async fn busy_source_port_falls_back_to_ephemeral() {
        let held = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let busy = held.local_addr().unwrap().port();
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 64];
            if let Ok((n, peer)) = server.recv_from(&mut b).await {
                let _ = server.send_to(&b[..n], peer).await;
            }
        });
        let r = probe("127.0.0.1", addr.port(), b"x", 3, Some(busy))
            .await
            .unwrap();
        assert!(r.responded);
        assert_ne!(r.local_port, busy);
        assert_ne!(r.local_port, 0);
    }

    #[tokio::test]
    async fn probe_times_out_with_no_server() {
        // Nothing listening on this ephemeral port → no reply.
        let r = probe("127.0.0.1", 1, b"x", 1, None).await.unwrap();
        assert!(!r.responded);
        assert_eq!(r.length, 0);
    }

    #[tokio::test]
    async fn probes_sharing_a_source_port_take_turns() {
        let want = free_udp_port().await;
        let server = spawn_fixed_port_server(want).await;
        let one = probe("127.0.0.1", server, b"a", 3, Some(want));
        let two = probe("127.0.0.1", server, b"b", 3, Some(want));
        let (one, two) = tokio::join!(one, two);
        assert_eq!(one.unwrap().response.as_deref(), Some("a"));
        assert_eq!(two.unwrap().response.as_deref(), Some("b"));
    }
}
