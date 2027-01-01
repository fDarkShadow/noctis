//! Persistent raw TCP/TLS socket for multi-round-trip exchanges.
//!
//! Unlike `tcp_connect` (one send, one read) and `tcp_dialogue` (a fixed
//! command/frame list resolved up front), this primitive keeps one connection
//! open across several engine steps so a later frame can be *computed from* an
//! earlier reply. It is the building block for binary challenge–response
//! protocols — e.g. the Erlang distribution handshake
//! (`send NAME_MSG → read challenge → send MD5(cookie+challenge) → read result`)
//! — and mirrors NASL's `open_sock_tcp` / `send` / `recv` / `close`.
//!
//! The engine drives the exchange through `tcp_open`, `tcp_send`,
//! `tcp_starttls` (upgrade the open cleartext socket to TLS in place) and
//! `tcp_close`; between `tcp_send` steps an ordinary `script`
//! step computes the next frame with the existing `unpack` / `md5` / `pack`
//! builtins. No protocol specifics live here — the feed drives every byte.

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use super::legacy_tls::{self, ClientTls};

use rustls::pki_types::ServerName;

use super::tcp::insecure_client_config;
use crate::error::{NoctisError, Result};

/// Idle gap that marks the end of one reply (the socket stays open). The first
/// byte of a reply may take up to the step's `timeout_secs` (#1336).
const READ_IDLE_MS: u64 = 500;
/// Hard cap on bytes accumulated for a single reply.
const MAX_REPLY_BYTES: usize = 64 * 1024;
/// Reserved source ports tried (from the top down) by `reserved_source_port`.
/// BSD r-services accept 512–1023 (`IPPORT_RESERVED / 2 ..= IPPORT_RESERVED - 1`).
const RESERVED_PORT_RANGE: std::ops::RangeInclusive<u16> = 512..=1023;
/// Bound on how many reserved ports are tried when the top ones are busy.
const RESERVED_PORT_ATTEMPTS: usize = 64;

/// Length-prefixed protocols whose reply is complete as soon as the announced
/// number of bytes has arrived (`reply_framing:` on `tcp_send`), so a feed that
/// exchanges many frames does not pay the idle gap on each of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReplyFraming {
    /// NetBIOS session service / SMB over TCP: 1 type byte, 3 big-endian length bytes.
    Nbss,
    /// Connection-oriented DCE/RPC: `frag_length`, little-endian u16 at offset 8.
    Dcerpc,
}

impl ReplyFraming {
    /// `true` once `buf` holds the whole first frame it announces.
    fn is_complete(self, buf: &[u8]) -> bool {
        let total = match self {
            ReplyFraming::Nbss => match buf {
                [_, a, b, c, ..] => 4 + u32::from_be_bytes([0, *a, *b, *c]) as usize,
                _ => return false,
            },
            ReplyFraming::Dcerpc => match buf.get(8..10) {
                Some([lo, hi]) => u16::from_le_bytes([*lo, *hi]) as usize,
                _ => return false,
            },
        };
        buf.len() >= total
    }
}

/// A live connection held in the execution context across steps.
pub enum Conn {
    Plain(TcpStream),
    Tls(Box<ClientTls>),
}

/// Result of `tcp_open` — stored via `store_as`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenResult {
    pub connected: bool,
    /// Greeting bytes as lossy text, when `read_banner` captured any.
    pub banner: Option<String>,
    /// Greeting bytes as lowercase hex, when any arrived.
    pub banner_hex: Option<String>,
    /// Local (source) port of the connection; 0 when it could not be opened.
    /// Below 1024 when `reserved_source_port` obtained a reserved port.
    pub local_port: u16,
    /// Local (source) IP address of the connection — the address the target
    /// sees; `None` when it could not be opened or read.
    #[serde(default)]
    pub local_ip: Option<String>,
    /// Whether both ends negotiated TCP timestamps (RFC 7323) on this connection,
    /// as reported by the scanner's kernel; `None` when it cannot tell (not
    /// Linux, or not connected). `false` too when the scanner disabled them.
    #[serde(default)]
    pub tcp_timestamps: Option<bool>,
    pub duration_ms: u64,
}

/// Result of `tcp_send` — stored via `store_as`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendResult {
    /// The handle was open and the frame was written.
    pub sent: bool,
    /// At least one reply byte arrived before the idle gap / EOF.
    pub responded: bool,
    /// Reply as lossy text (ASCII markers inside binary replies survive).
    pub response: Option<String>,
    /// Reply as lowercase hex — use for binary offset parsing (`u32be`, …).
    pub response_hex: Option<String>,
    pub length: usize,
    pub duration_ms: u64,
}

/// Result of `tcp_starttls` — stored via `store_as`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartTlsResult {
    /// The handle was a cleartext socket and the TLS handshake completed on it.
    pub upgraded: bool,
    /// Negotiated protocol, e.g. `"TLSv1_3"` (same form as `tls_check`).
    pub protocol_version: Option<String>,
    pub cipher_suite: Option<String>,
    /// Leaf certificate fields (the certificate itself is never verified).
    pub cert_subject: Option<String>,
    pub cert_issuer: Option<String>,
    pub cert_expiry: Option<String>,
    pub cert_sans: Vec<String>,
    /// Why the upgrade failed (no such handle, already TLS, handshake error).
    pub error: Option<String>,
    pub duration_ms: u64,
}

#[cfg(test)]
fn to_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim_end().to_string()
}

#[cfg(test)]
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// How long to wait for the first reply byte: the step's `timeout_secs`, never
/// less than the idle gap (so `timeout_secs: 0` keeps the old 500 ms poll).
pub fn first_byte_wait(timeout_secs: u64) -> Duration {
    Duration::from_millis(timeout_secs.saturating_mul(1000).max(READ_IDLE_MS))
}

/// Read one reply: wait up to `first_wait` for the first byte, then read until
/// no bytes arrive for `READ_IDLE_MS`, EOF, or the byte cap. With `framing`, the
/// reply ends as soon as the announced frame is in, and a frame still short of
/// its length may pause, but the whole read is bounded by `first_wait` so a peer
/// trickling bytes cannot hold the step.
async fn read_reply<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    first_wait: Duration,
    framing: Option<ReplyFraming>,
) -> Vec<u8> {
    let mut acc = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + first_wait;
    loop {
        let wait = if framing.is_some() {
            deadline.saturating_duration_since(tokio::time::Instant::now())
        } else if acc.is_empty() {
            first_wait
        } else {
            Duration::from_millis(READ_IDLE_MS)
        };
        match timeout(wait, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break, // EOF
            Ok(Ok(n)) => {
                acc.extend_from_slice(&chunk[..n]);
                if acc.len() >= MAX_REPLY_BYTES || framing.is_some_and(|f| f.is_complete(&acc)) {
                    break;
                }
            }
            Ok(Err(_)) => break, // read error
            Err(_) => break,     // no first byte in time, or idle gap → reply complete
        }
    }
    acc
}

/// Connect to `addr` from a reserved source port, trying ports from 1023 down.
/// `Ok(None)` means no reserved port could be bound (insufficient privilege or
/// every tried port busy) and the caller should connect normally; a connect
/// error other than a busy 4-tuple (refused, unreachable, timeout) is returned.
async fn connect_from_reserved_port(addr: &str, timeout_secs: u64) -> Result<Option<TcpStream>> {
    let target = tokio::net::lookup_host(addr)
        .await
        .map_err(|e| NoctisError::Tcp(format!("resolve {addr}: {e}")))?
        .next()
        .ok_or_else(|| NoctisError::Tcp(format!("resolve {addr}: no address")))?;
    let local_ip: std::net::IpAddr = if target.is_ipv4() {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    };
    for src in RESERVED_PORT_RANGE.rev().take(RESERVED_PORT_ATTEMPTS) {
        let sock = if target.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }
        .map_err(|e| NoctisError::Tcp(format!("socket: {e}")))?;
        let _ = sock.set_reuseaddr(true);
        match sock.bind((local_ip, src).into()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                tracing::warn!(%addr, "reserved source port unavailable (needs root or CAP_NET_BIND_SERVICE); using an ephemeral port");
                return Ok(None);
            }
            Err(_) => continue, // busy — try the next one down
        }
        match timeout(Duration::from_secs(timeout_secs), sock.connect(target)).await {
            Ok(Ok(s)) => return Ok(Some(s)),
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::AddrNotAvailable
                ) =>
            {
                continue; // same 4-tuple still in TIME_WAIT
            }
            Ok(Err(e)) => return Err(NoctisError::Tcp(format!("connect {addr}: {e}"))),
            Err(_) => return Err(NoctisError::Tcp(format!("connect {addr}: timed out"))),
        }
    }
    tracing::warn!(%addr, "no free reserved source port; using an ephemeral port");
    Ok(None)
}

/// TLS client handshake over `tcp` (any certificate accepted). `timeout_secs`
/// bounds the handshake when given.
async fn tls_handshake(
    tcp: TcpStream,
    host: &str,
    timeout_secs: Option<u64>,
) -> Result<TlsStream<TcpStream>> {
    let peer = match tcp.peer_addr() {
        Ok(a) => format!("{host}:{}", a.port()),
        Err(_) => host.to_string(),
    };
    let connector = TlsConnector::from(Arc::new(insecure_client_config()?));
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| NoctisError::Tcp(format!("invalid host for TLS SNI: {e}")))?;
    let handshake = connector.connect(server_name, tcp);
    let res = match timeout_secs {
        Some(secs) => timeout(Duration::from_secs(secs.max(1)), handshake)
            .await
            .map_err(|_| NoctisError::Tcp(format!("TLS handshake {peer}: timed out")))?,
        None => handshake.await,
    };
    res.map_err(|e| NoctisError::Tcp(format!("TLS handshake {peer}: {e}")))
}

impl Conn {
    /// Open a connection (optionally wrapped in TLS). Does not read anything.
    ///
    /// `reserved_source_port` connects from a reserved source port (512–1023),
    /// which BSD r-services (rshd/rlogind) demand of their clients. When no
    /// reserved port can be bound (no root / CAP_NET_BIND_SERVICE, or all busy)
    /// the connection falls back to an ordinary ephemeral source port; callers
    /// read the port actually used with [`Conn::local_port`].
    pub async fn open(
        host: &str,
        port: u16,
        use_tls: bool,
        timeout_secs: u64,
        reserved_source_port: bool,
    ) -> Result<Conn> {
        let addr = format!("{host}:{port}");
        let reserved = if reserved_source_port {
            connect_from_reserved_port(&addr, timeout_secs).await?
        } else {
            None
        };
        let tcp = match reserved {
            Some(s) => s,
            None => {
                match timeout(Duration::from_secs(timeout_secs), TcpStream::connect(&addr)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => return Err(NoctisError::Tcp(format!("connect {addr}: {e}"))),
                    Err(_) => return Err(NoctisError::Tcp(format!("connect {addr}: timed out"))),
                }
            }
        };
        if use_tls {
            // rustls first, then the legacy OpenSSL stack on a new connection
            // (from a reserved port again when one was asked for, #2446).
            let config = Arc::new(insecure_client_config()?);
            let reconnect = || async move {
                let again = if reserved_source_port {
                    connect_from_reserved_port(&addr, timeout_secs).await?
                } else {
                    None
                };
                match again {
                    Some(s) => Ok(s),
                    None => {
                        match timeout(Duration::from_secs(timeout_secs), TcpStream::connect(&addr))
                            .await
                        {
                            Ok(Ok(s)) => Ok(s),
                            Ok(Err(e)) => Err(NoctisError::Tcp(format!("connect {addr}: {e}"))),
                            Err(_) => Err(NoctisError::Tcp(format!("connect {addr}: timed out"))),
                        }
                    }
                }
            };
            let tls = legacy_tls::connect(
                tcp,
                host,
                config,
                Some(Duration::from_secs(timeout_secs.max(1))),
                reconnect,
            )
            .await
            .map_err(|e| NoctisError::Tcp(format!("TLS handshake {host}:{port}: {e}")))?;
            Ok(Conn::Tls(Box::new(tls)))
        } else {
            Ok(Conn::Plain(tcp))
        }
    }

    /// STARTTLS: run a TLS client handshake on an open cleartext connection
    /// and return the TLS-wrapped connection, with the negotiated session
    /// details. Same insecure config as `tls: true` (any certificate is
    /// accepted). The handshake is bounded by `timeout_secs`.
    ///
    /// An already-TLS connection is handed back unchanged in `Err`, so the
    /// caller keeps it; a failed handshake consumes the socket (its state is
    /// undefined mid-handshake) and returns `Err((None, …))`.
    pub async fn starttls(
        self,
        host: &str,
        timeout_secs: u64,
    ) -> std::result::Result<(Conn, StartTlsResult), (Option<Conn>, NoctisError)> {
        let tcp = match self {
            Conn::Plain(tcp) => tcp,
            tls @ Conn::Tls(_) => {
                return Err((
                    Some(tls),
                    NoctisError::Tcp("socket is already TLS".to_string()),
                ))
            }
        };
        // rustls only: a failed handshake leaves the upgraded session unusable
        // and the cleartext prelude cannot be replayed, so there is no legacy
        // OpenSSL retry here (unlike `tls: true` connections).
        let stream = ClientTls::Rustls(Box::new(
            tls_handshake(tcp, host, Some(timeout_secs))
                .await
                .map_err(|e| (None, e))?,
        ));
        let session = stream.session_info();
        let cert = super::tls::cert_info(session.chain.first().map(Vec::as_slice));
        let result = StartTlsResult {
            upgraded: true,
            protocol_version: session.protocol_version,
            cipher_suite: session.cipher_suite,
            cert_subject: cert.subject,
            cert_issuer: cert.issuer,
            cert_expiry: cert.expiry,
            cert_sans: cert.sans,
            error: None,
            duration_ms: 0,
        };
        Ok((Conn::Tls(Box::new(stream)), result))
    }

    /// Local (source) port of the underlying TCP connection, 0 if unknown.
    pub fn local_port(&self) -> u16 {
        let tcp = match self {
            Conn::Plain(s) => s,
            Conn::Tls(s) => s.tcp(),
        };
        tcp.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    /// Whether TCP timestamps were negotiated, read from `TCP_INFO` (no extra
    /// packet, no privilege). `None` when unknown.
    #[cfg(target_os = "linux")]
    pub fn tcp_timestamps(&self) -> Option<bool> {
        use std::os::fd::AsRawFd;
        let tcp = match self {
            Conn::Plain(s) => s,
            Conn::Tls(s) => s.tcp(),
        };
        // SAFETY: `tcp_info` is plain old data, `len` is its size and the fd is
        // open for the lifetime of `tcp`.
        let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                tcp.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                std::ptr::from_mut(&mut info).cast(),
                &mut len,
            )
        };
        // Bit 0 of tcpi_options is TCPI_OPT_TIMESTAMPS.
        (rc == 0).then_some(info.tcpi_options & 1 != 0)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn tcp_timestamps(&self) -> Option<bool> {
        None
    }

    /// Local (source) IP of the underlying TCP connection, `None` if unknown.
    pub fn local_ip(&self) -> Option<String> {
        let tcp = match self {
            Conn::Plain(s) => s,
            Conn::Tls(s) => s.tcp(),
        };
        tcp.local_addr().ok().map(|a| a.ip().to_string())
    }

    /// Write a frame verbatim.
    pub async fn send(&mut self, bytes: &[u8]) -> Result<()> {
        let r = match self {
            Conn::Plain(s) => s.write_all(bytes).await,
            Conn::Tls(s) => s.write_all(bytes).await,
        };
        r.map_err(|e| NoctisError::Tcp(format!("send: {e}")))
    }

    /// Read one reply: up to `first_wait` for the first byte (see
    /// [`first_byte_wait`]), then until the idle gap / EOF / byte cap.
    pub async fn read_reply(&mut self, first_wait: Duration) -> Vec<u8> {
        self.read_framed_reply(first_wait, None).await
    }

    /// Same, ending early on a complete `framing` frame.
    pub async fn read_framed_reply(
        &mut self,
        first_wait: Duration,
        framing: Option<ReplyFraming>,
    ) -> Vec<u8> {
        match self {
            Conn::Plain(s) => read_reply(s, first_wait, framing).await,
            Conn::Tls(s) => read_reply(s, first_wait, framing).await,
        }
    }
}

/// Test-only STARTTLS server (SMTP-shaped): cleartext `220 ready` greeting,
/// `STARTTLS` → `220 go ahead`, then a TLS handshake on the same socket with a
/// self-signed certificate (CN `noctis-starttls-test`, SAN `starttls.test`);
/// over TLS it answers `PING` with `PONG-TLS`. Any other cleartext command is
/// answered `502 no` and the session ends. Shared with the runner tests.
#[cfg(test)]
pub(crate) mod starttls_test_server {
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    // Throwaway test-only key pair (self-signed, never used outside tests).
    const CERT_PEM: &str = concat!(
        "-----BEGIN CERTIFICATE-----\n",
        "MIIBrzCCAVWgAwIBAgIUKg76qQzhtbXlhzEbsNXErDF4wB4wCgYIKoZIzj0EAwIw\n",
        "HzEdMBsGA1UEAwwUbm9jdGlzLXN0YXJ0dGxzLXRlc3QwIBcNMjYxMjA2MDI1NzEz\n",
        "WhgPMjEyNjExMTIwMjU3MTNaMB8xHTAbBgNVBAMMFG5vY3Rpcy1zdGFydHRscy10\n",
        "ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbWAea7QK96/TWtffI20VYenj\n",
        "gVPHjGj41W1J+LUe0mIC7PYB6DT2irMaDN4lUwoTJdN754YpBYgqlxG5+Me35qNt\n",
        "MGswHQYDVR0OBBYEFC8KECW5aKeTwoSDXyTzhLNTLnfnMB8GA1UdIwQYMBaAFC8K\n",
        "ECW5aKeTwoSDXyTzhLNTLnfnMA8GA1UdEwEB/wQFMAMBAf8wGAYDVR0RBBEwD4IN\n",
        "c3RhcnR0bHMudGVzdDAKBggqhkjOPQQDAgNIADBFAiA/H9S0zglvwI/tksax09e/\n",
        "GdB6CCJZbk7hrm3GX4lvRwIhAMKdXEk9fSCoY/YmYHCTkIPmVEakyvlEVUlV+M+R\n",
        "lHz3\n",
        "-----END CERTIFICATE-----\n",
    );
    const KEY_PEM: &str = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgPIRVbPqQqeP172rz\n",
        "eA5Kp63Sie7kpx0dDA9893Mbbg+hRANCAARtYB5rtAr3r9Na198jbRVh6eOBU8eM\n",
        "aPjVbUn4tR7SYgLs9gHoNPaKsxoM3iVTChMl03vnhikFiCqXEbn4x7fm\n",
        "-----END PRIVATE KEY-----\n",
    );

    fn acceptor() -> TlsAcceptor {
        let cert = CertificateDer::from_pem_slice(CERT_PEM.as_bytes()).unwrap();
        let key = PrivateKeyDer::from_pem_slice(KEY_PEM.as_bytes()).unwrap();
        let config =
            rustls::ServerConfig::builder_with_provider(crate::checks::tcp::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
        TlsAcceptor::from(Arc::new(config))
    }

    /// Serve direct TLS (no STARTTLS prelude) with this modern rustls config,
    /// keeping each session open briefly; returns the port.
    pub(crate) async fn spawn_direct_tls() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    if let Ok(_tls) = acceptor().accept(sock).await {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                });
            }
        });
        (port, h)
    }

    /// Serve one connection; returns the listening address.
    pub async fn spawn() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let _ = sock.write_all(b"220 ready\r\n").await;
            let mut buf = [0u8; 256];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if &buf[..n] != b"STARTTLS\r\n" {
                let _ = sock.write_all(b"502 no\r\n").await;
                return;
            }
            let _ = sock.write_all(b"220 go ahead\r\n").await;
            let Ok(mut tls) = acceptor().accept(sock).await else {
                return;
            };
            let n = tls.read(&mut buf).await.unwrap_or(0);
            if &buf[..n] == b"PING" {
                let _ = tls.write_all(b"PONG-TLS").await;
                let _ = tls.flush().await;
            }
            // keep the session up past the client's read
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        });
        addr
    }
}

#[cfg(test)]
mod tests {
    use super::starttls_test_server;
    use super::*;
    use tokio::net::TcpListener;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tcp_timestamps_follow_the_kernel_setting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let conn = Conn::open("127.0.0.1", port, false, 5, false)
            .await
            .unwrap();
        let enabled = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_timestamps")
            .map(|v| v.trim() != "0")
            .unwrap_or(true);
        assert_eq!(conn.tcp_timestamps(), Some(enabled));
    }

    /// A scripted challenge–response server mirroring the Erlang flow:
    /// greet, then reply to frame 1 with a 4-byte challenge, and to frame 2
    /// with "ok" only when it carries the expected digest bytes.
    async fn challenge_server() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.write_all(b"HELLO\r\n").await;
                let mut buf = [0u8; 1024];
                // frame 1 → challenge 0x01020304
                if let Ok(n) = sock.read(&mut buf).await {
                    if n > 0 {
                        let _ = sock.write_all(&[0x00, 0x01, 0x02, 0x03, 0x04]).await;
                    }
                }
                // frame 2 → "accepted" when the last 4 bytes are the digest
                if let Ok(n) = sock.read(&mut buf).await {
                    if n >= 4 && buf[n - 4..n] == [0xde, 0xad, 0xbe, 0xef] {
                        let _ = sock.write_all(b"accepted").await;
                    } else {
                        let _ = sock.write_all(b"denied").await;
                    }
                }
            }
        });
        addr
    }

    /// `tcp_open` with `tls: true` reaches an RSA-key-exchange-only server
    /// through the legacy OpenSSL retry (#2446).
    #[tokio::test]
    async fn tls_open_falls_back_to_legacy_stack() {
        use crate::checks::legacy_tls::test_server::{spawn, Mode};
        let port = spawn(Mode::RsaKex).await;
        let mut c = Conn::open("127.0.0.1", port, true, 5, false).await.unwrap();
        assert!(c.local_port() > 0);
        c.send(b"PING\n").await.unwrap();
        let reply = c.read_reply(first_byte_wait(5)).await;
        assert_eq!(to_text(&reply), "PONG-LEGACY");
    }

    /// A framed read returns as soon as the frame is in, even when it arrives in
    /// two segments further apart than the idle gap.
    #[tokio::test]
    async fn framed_reply_waits_for_the_announced_length_only() {
        // NBSS: 4 payload bytes. DCE/RPC: frag_length 12 at offset 8.
        for (framing, frame) in [
            (ReplyFraming::Nbss, vec![0, 0, 0, 4, 1, 2, 3, 4]),
            (
                ReplyFraming::Dcerpc,
                vec![5, 0, 2, 3, 16, 0, 0, 0, 12, 0, 0, 0],
            ),
        ] {
            let (mut server, mut client) = tokio::io::duplex(64);
            let sent = frame.clone();
            let writer = tokio::spawn(async move {
                server.write_all(&sent[..6]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(READ_IDLE_MS + 200)).await;
                server.write_all(&sent[6..]).await.unwrap();
                tokio::time::sleep(Duration::from_secs(30)).await; // stays open
            });
            let start = std::time::Instant::now();
            let got = read_reply(&mut client, first_byte_wait(5), Some(framing)).await;
            assert_eq!(got, frame);
            assert!(start.elapsed() < Duration::from_secs(5));
            writer.abort();
        }
    }

    /// A peer trickling an announced frame byte by byte cannot outlast `first_wait`.
    #[tokio::test]
    async fn framed_reply_has_an_overall_deadline() {
        let (mut server, mut client) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            server.write_all(&[0, 0, 0xff, 0xff]).await.unwrap();
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                server.write_all(&[1]).await.unwrap();
            }
        });
        let got = read_reply(&mut client, first_byte_wait(3), Some(ReplyFraming::Nbss)).await;
        assert!(got.len() < 12, "{}", got.len());
        writer.abort();
    }

    #[tokio::test]
    async fn multi_round_trip_computed_frame() {
        let addr = challenge_server().await;
        let mut c = Conn::open(&addr.ip().to_string(), addr.port(), false, 5, false)
            .await
            .unwrap();

        // banner
        let banner = c.read_reply(first_byte_wait(5)).await;
        assert_eq!(to_text(&banner), "HELLO");

        // frame 1 → challenge
        c.send(&[0xaa]).await.unwrap();
        let reply = c.read_reply(first_byte_wait(5)).await;
        let hex = to_hex(&reply);
        assert_eq!(hex, "0001020304");
        // parse the big-endian u32 challenge at byte offset 1 (hex offset 2)
        assert_eq!(&hex[2..], "01020304");

        // frame 2 → built from the "computed" digest bytes
        c.send(&[0xde, 0xad, 0xbe, 0xef]).await.unwrap();
        let result = c.read_reply(first_byte_wait(5)).await;
        assert_eq!(to_text(&result), "accepted");
    }

    /// Replies to the first frame only after `delay_ms` (#1336 / #1417).
    async fn slow_server(delay_ms: u64) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = sock.read(&mut buf).await {
                    if n > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        let _ = sock.write_all(b"late").await;
                        // a pause shorter than the idle gap keeps the reply in one piece
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        let _ = sock.write_all(b" reply").await;
                    }
                }
                // keep the socket open past the reads
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn first_byte_waits_up_to_timeout_secs() {
        let addr = slow_server(1200).await;
        let mut c = Conn::open("127.0.0.1", addr.port(), false, 5, false)
            .await
            .unwrap();
        c.send(b"go").await.unwrap();
        let reply = c.read_reply(first_byte_wait(3)).await;
        assert_eq!(to_text(&reply), "late reply");
    }

    #[tokio::test]
    async fn first_byte_wait_is_bounded() {
        let addr = slow_server(3000).await;
        let mut c = Conn::open("127.0.0.1", addr.port(), false, 5, false)
            .await
            .unwrap();
        c.send(b"go").await.unwrap();
        let start = std::time::Instant::now();
        let reply = c.read_reply(first_byte_wait(1)).await;
        assert!(reply.is_empty());
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(950) && took < Duration::from_millis(2500));
    }

    #[test]
    fn first_byte_wait_never_below_idle_gap() {
        assert_eq!(first_byte_wait(0), Duration::from_millis(READ_IDLE_MS));
        assert_eq!(first_byte_wait(10), Duration::from_secs(10));
        assert_eq!(first_byte_wait(u64::MAX), Duration::from_millis(u64::MAX));
    }

    #[tokio::test]
    async fn open_failure_is_an_error() {
        // Nothing listening on this port → connect error.
        let err = Conn::open("127.0.0.1", 1, false, 2, false).await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn reserved_source_port_or_ephemeral_fallback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_sock, peer) = listener.accept().await.unwrap();
            peer.port()
        });
        let c = Conn::open("127.0.0.1", addr.port(), false, 5, true)
            .await
            .unwrap();
        let local = c.local_port();
        assert_eq!(server.await.unwrap(), local);
        // Root / CAP_NET_BIND_SERVICE gets a reserved port; otherwise the
        // connection still succeeds from an ephemeral one.
        assert!(local != 0);
        if local < 1024 {
            assert!(RESERVED_PORT_RANGE.contains(&local));
        }
    }

    #[tokio::test]
    async fn plain_open_uses_ephemeral_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let c = Conn::open("127.0.0.1", addr.port(), false, 5, false)
            .await
            .unwrap();
        assert!(c.local_port() >= 1024);
    }

    #[tokio::test]
    async fn starttls_upgrades_the_open_socket() {
        let addr = starttls_test_server::spawn().await;
        let mut c = Conn::open("127.0.0.1", addr.port(), false, 5, false)
            .await
            .unwrap();
        assert_eq!(
            to_text(&c.read_reply(first_byte_wait(5)).await),
            "220 ready"
        );
        c.send(b"STARTTLS\r\n").await.unwrap();
        assert_eq!(
            to_text(&c.read_reply(first_byte_wait(5)).await),
            "220 go ahead"
        );

        let Ok((mut c, info)) = c.starttls("127.0.0.1", 5).await else {
            panic!("STARTTLS handshake failed");
        };
        assert!(info.upgraded);
        assert!(matches!(c, Conn::Tls(_)));
        assert!(info
            .protocol_version
            .as_deref()
            .unwrap()
            .starts_with("TLSv1_"));
        assert!(info.cipher_suite.is_some());
        assert!(info
            .cert_subject
            .as_deref()
            .unwrap()
            .contains("noctis-starttls-test"));
        assert_eq!(info.cert_sans, vec!["starttls.test".to_string()]);

        // the same connection now carries TLS records
        c.send(b"PING").await.unwrap();
        assert_eq!(to_text(&c.read_reply(first_byte_wait(5)).await), "PONG-TLS");

        // a second upgrade is refused and the TLS socket is handed back intact
        match c.starttls("127.0.0.1", 5).await {
            Err((Some(Conn::Tls(_)), _)) => {}
            _ => panic!("already-TLS socket must be returned unchanged"),
        }
    }

    #[tokio::test]
    async fn starttls_on_a_non_tls_peer_fails() {
        // The peer answers the ClientHello with cleartext and closes.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(b"500 what?\r\n").await;
            }
        });
        let c = Conn::open("127.0.0.1", addr.port(), false, 5, false)
            .await
            .unwrap();
        match c.starttls("127.0.0.1", 5).await {
            Err((None, e)) => assert!(e.to_string().contains("TLS handshake")),
            _ => panic!("handshake against a cleartext peer must fail"),
        }
    }

    #[tokio::test]
    async fn starttls_handshake_is_bounded_by_timeout() {
        // The peer accepts and never answers the ClientHello.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((_sock, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
        let c = Conn::open("127.0.0.1", addr.port(), false, 5, false)
            .await
            .unwrap();
        let start = std::time::Instant::now();
        let res = c.starttls("127.0.0.1", 1).await;
        assert!(matches!(res, Err((None, _))));
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}
