use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use webpki_roots::TLS_SERVER_ROOTS;
use x509_parser::prelude::*;

use crate::error::{NoctisError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsResult {
    pub connected: bool,
    pub protocol_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub cert_valid: bool,
    pub cert_subject: Option<String>,
    pub cert_issuer: Option<String>,
    pub cert_expiry: Option<String>,
    pub cert_sans: Vec<String>,
    pub duration_ms: u64,
}

pub async fn inspect(host: &str, port: u16, timeout_secs: u64) -> Result<TlsResult> {
    let addr = format!("{host}:{port}");
    let start = std::time::Instant::now();

    let stream = tokio::time::timeout(Duration::from_secs(timeout_secs), TcpStream::connect(&addr))
        .await
        .map_err(|_| NoctisError::Tls(format!("connect timeout: {addr}")))?
        .map_err(|e| NoctisError::Tls(format!("connect {addr}: {e}")))?;

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(TLS_SERVER_ROOTS.iter().cloned());

    let config = ClientConfig::builder_with_provider(crate::checks::tcp::crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| NoctisError::Tls(format!("TLS config: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(config));

    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| NoctisError::Tls(format!("invalid server name: {e}")))?;

    let tls_stream = connector
        .connect(server_name, stream)
        .await
        .map_err(|e| NoctisError::Tls(format!("TLS handshake: {e}")))?;

    let duration_ms = start.elapsed().as_millis() as u64;
    let conn = tls_stream.get_ref().1;

    let protocol_version = conn.protocol_version().map(|v| format!("{v:?}"));

    let cipher_suite = conn.negotiated_cipher_suite().map(|cs| format!("{cs:?}"));

    let cert = peer_cert_info(conn);

    Ok(TlsResult {
        connected: true,
        protocol_version,
        cipher_suite,
        cert_valid: cert.parsed,
        cert_subject: cert.subject,
        cert_issuer: cert.issuer,
        cert_expiry: cert.expiry,
        cert_sans: cert.sans,
        duration_ms,
    })
}

/// Leaf certificate fields of an established TLS session.
#[derive(Debug, Default)]
pub(crate) struct CertInfo {
    /// The leaf certificate was present and parsed as X.509.
    pub parsed: bool,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub expiry: Option<String>,
    pub sans: Vec<String>,
}

/// Read the peer's leaf certificate (subject, issuer, expiry, SANs) from a
/// completed handshake. Shared by `tls_check` and `tcp_starttls`.
pub(crate) fn peer_cert_info(conn: &rustls::CommonState) -> CertInfo {
    let mut info = CertInfo::default();
    let Some(leaf) = conn.peer_certificates().and_then(|c| c.first()) else {
        return info;
    };
    let Ok((_, cert)) = X509Certificate::from_der(leaf.as_ref()) else {
        return info;
    };
    info.parsed = true;
    info.subject = Some(cert.subject().to_string());
    info.issuer = Some(cert.issuer().to_string());
    info.expiry = Some(
        cert.validity()
            .not_after
            .to_rfc2822()
            .unwrap_or_else(|_| "unknown".to_string()),
    );
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for san in &san_ext.value.general_names {
            let s = match san {
                GeneralName::DNSName(n) => n.to_string(),
                GeneralName::IPAddress(b) => {
                    if b.len() == 4 {
                        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
                    } else {
                        format!("{b:?}")
                    }
                }
                other => format!("{other:?}"),
            };
            info.sans.push(s);
        }
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ClientConfig::builder()` panics here (rustls has both ring and aws-lc-rs,
    /// so there is no process default provider): a TLS handshake attempt must
    /// return a result, not panic.
    #[tokio::test]
    async fn inspect_reaches_the_handshake_without_panicking() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Accept then drop: the handshake fails cleanly.
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let res = inspect("127.0.0.1", port, 2).await;
        assert!(
            matches!(res, Err(NoctisError::Tls(ref m)) if m.starts_with("TLS handshake")),
            "{res:?}"
        );
    }
}
