use std::borrow::Cow;
use std::collections::HashMap;
use std::io::Read;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use indexmap::IndexMap;
use reqwest::header::HeaderValue;
use reqwest::{header::HeaderMap, redirect::Policy, Client, Method};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::error::{NoctisError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpResult {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: String,
    /// MD5 (lowercase hex) of the raw body bytes, taken before the lossy UTF-8
    /// conversion of `body` — the only way to fingerprint a binary file (favicon,
    /// logo image) from a feed.
    pub body_md5: String,
    pub duration_ms: u64,
    pub url: String,
    /// Protocol version of the reply: `"1.1"`, `"2"` (or `"1.0"`, `"0.9"`, `"3"`).
    pub http_version: String,
}

/// MD5 of `bytes` as lowercase hex.
fn body_md5_hex(bytes: &[u8]) -> String {
    use md5::Digest;
    md5::Md5::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Largest body `gunzip_body` expands to; the rest of a bigger one is dropped.
const MAX_GUNZIP_BYTES: u64 = 8 * 1024 * 1024;

/// Undo a `Content-Encoding: gzip` reply. No step asks for compression, but
/// some applications force it, and their text could then not be matched. A
/// body that is not gzip, or yields nothing, is returned as received.
fn gunzip_body<'a>(bytes: &'a [u8], headers: &HashMap<String, String>) -> Cow<'a, [u8]> {
    let gzip = headers
        .get("content-encoding")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
    if !gzip {
        return Cow::Borrowed(bytes);
    }
    let mut out = Vec::new();
    // A truncated stream errors after filling `out` with what it could read.
    let _ = flate2::read::GzDecoder::new(bytes)
        .take(MAX_GUNZIP_BYTES)
        .read_to_end(&mut out);
    if out.is_empty() {
        Cow::Borrowed(bytes)
    } else {
        Cow::Owned(out)
    }
}

/// Decode a response body (lossy UTF-8). Textual replies (`text/*`, or no
/// `Content-Type`) also get regular line endings: a run of CR before LF
/// becomes one CRLF and a lone CR becomes LF. Real files mix these up (WordPress
/// readmes ending lines with `\r\r\n`), which defeats line-anchored patterns.
pub(crate) fn decode_body(bytes: &[u8], content_type: Option<&str>) -> String {
    let text = String::from_utf8_lossy(bytes).into_owned();
    let textual =
        content_type.is_none_or(|c| c.trim_start().to_ascii_lowercase().starts_with("text/"));
    if !textual || !text.contains('\r') {
        return text;
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\r' {
            out.push(c);
            continue;
        }
        let mut run = 1;
        while chars.next_if_eq(&'\r').is_some() {
            run += 1;
        }
        if chars.peek() == Some(&'\n') {
            out.push('\r');
        } else {
            out.extend(std::iter::repeat_n('\n', run));
        }
    }
    out
}

/// Protocol version a step asks for (`http_version:`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum HttpVersion {
    #[default]
    Http11,
    Http2,
}

impl HttpVersion {
    /// Parse a step's `http_version:` (`None` = HTTP/1.1).
    pub fn parse(s: Option<&str>) -> Result<Self> {
        match s.map(str::trim) {
            None | Some("1.1") => Ok(Self::Http11),
            Some("2") => Ok(Self::Http2),
            Some(other) => Err(NoctisError::StepError {
                test: String::new(),
                step: String::new(),
                message: format!("invalid http_version: {other:?} (expected \"1.1\" or \"2\")"),
            }),
        }
    }
}

fn version_label(v: reqwest::Version) -> String {
    match v {
        reqwest::Version::HTTP_09 => "0.9",
        reqwest::Version::HTTP_10 => "1.0",
        reqwest::Version::HTTP_11 => "1.1",
        reqwest::Version::HTTP_2 => "2",
        reqwest::Version::HTTP_3 => "3",
        _ => "unknown",
    }
    .to_string()
}

pub struct HttpCheck {
    client: Client,
    follow_redirects: bool,
    tls_insecure: bool,
    version: HttpVersion,
    timeout: Duration,
}

/// `User-Agent` sent unless the step sets its own. Some applications fail
/// without one (phpMyFAQ 3.1+ answers 500, #13147). Deliberately not a
/// browser string: several products apply anti-CSRF checks to "Mozilla".
pub const DEFAULT_USER_AGENT: &str = "noctis";

/// Most redirects followed, as reqwest's `Policy::limited(10)`.
const MAX_REDIRECTS: usize = 10;

/// How long an unused connection stays in a pool. Short on purpose: servers drop
/// idle connections too (Apache after 5 s by default), and reusing one they are
/// closing loses the request.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(1);

/// The HTTP clients of one scan, one per step configuration. Steps with the same
/// configuration share a client, and so its kept-alive connections: a new one
/// per request costs a TCP (and TLS) handshake each, and at a few tens of
/// thousands of requests per scan most of the CPU goes to `connect()`. No cookie
/// store, so nothing but the connection is shared between tests.
#[derive(Default)]
pub struct HttpClients(Mutex<HashMap<(bool, bool, u64, HttpVersion), Client>>);

impl HttpClients {
    /// An [`HttpCheck`] for a step, on the scan's client for that configuration.
    pub fn check(
        &self,
        follow_redirects: bool,
        tls_insecure: bool,
        timeout_secs: u64,
        version: HttpVersion,
    ) -> Result<HttpCheck> {
        let key = (follow_redirects, tls_insecure, timeout_secs, version);
        // Building under the lock keeps one client per key; it happens a
        // handful of times per scan.
        let mut clients = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let client = match clients.get(&key) {
            Some(c) => c.clone(),
            None => {
                let c = build_client(follow_redirects, tls_insecure, timeout_secs, version)?;
                clients.insert(key, c.clone());
                c
            }
        };
        Ok(HttpCheck {
            client,
            follow_redirects,
            tls_insecure,
            version,
            timeout: Duration::from_secs(timeout_secs),
        })
    }
}

fn build_client(
    follow_redirects: bool,
    tls_insecure: bool,
    timeout_secs: u64,
    version: HttpVersion,
) -> Result<Client> {
    let redirect = if follow_redirects {
        Policy::limited(10)
    } else {
        Policy::none()
    };

    let mut builder = Client::builder()
        .user_agent(DEFAULT_USER_AGENT)
        .redirect(redirect)
        .timeout(Duration::from_secs(timeout_secs))
        .danger_accept_invalid_certs(tls_insecure)
        .pool_idle_timeout(POOL_IDLE_TIMEOUT);
    if version == HttpVersion::Http2 {
        // ALPN `h2` only over TLS, prior knowledge over cleartext: the
        // exchange is HTTP/2 or it fails, never a silent HTTP/1.1 fallback.
        builder = builder.http2_prior_knowledge();
    } else {
        // The `http2` feature would otherwise advertise ALPN h2 on every
        // https step; a default step stays HTTP/1.1 as before.
        builder = builder.http1_only();
    }
    builder.build().map_err(NoctisError::Http)
}

impl HttpCheck {
    /// A check on a client of its own.
    #[cfg(test)]
    pub fn new(
        follow_redirects: bool,
        tls_insecure: bool,
        timeout_secs: u64,
        version: HttpVersion,
    ) -> Result<Self> {
        HttpClients::default().check(follow_redirects, tls_insecure, timeout_secs, version)
    }

    pub async fn run(
        &self,
        method: &str,
        url: &str,
        headers: &IndexMap<String, String>,
        body: Option<&str>,
    ) -> Result<HttpResult> {
        let method = Method::from_bytes(method.as_bytes()).map_err(|_| NoctisError::StepError {
            test: String::new(),
            step: String::new(),
            message: format!("invalid HTTP method: {method}"),
        })?;

        let mut req = self.client.request(method.clone(), url);

        let mut header_map = HeaderMap::new();
        for (k, v) in headers {
            if let (Ok(name), Ok(value)) = (
                reqwest::header::HeaderName::from_bytes(k.as_bytes()),
                reqwest::header::HeaderValue::from_str(v),
            ) {
                header_map.insert(name, value);
            }
        }
        req = req.headers(header_map);

        if let Some(b) = body {
            req = req.body(b.to_string());
        }

        let start = std::time::Instant::now();
        let resp = match req.send().await {
            Ok(r) => r,
            // rustls could not open the connection: an HTTPS server that only
            // speaks TLS 1.0/1.1 or static-RSA key exchange (#2446). Retry the
            // request over the legacy OpenSSL stack. Certificates are never
            // checked there, so only for steps that skip the check anyway.
            Err(e)
                if e.is_connect()
                    && !e.is_timeout()
                    && self.tls_insecure
                    && self.version == HttpVersion::Http11
                    && url.starts_with("https://") =>
            {
                match self.run_legacy(method, url, headers, body).await {
                    Ok(r) => return Ok(r),
                    Err(le) => {
                        tracing::debug!("legacy TLS retry failed: {le}");
                        return Err(NoctisError::Http(e));
                    }
                }
            }
            Err(e) => return Err(NoctisError::Http(e)),
        };

        let status = resp.status().as_u16();
        let url_final = resp.url().to_string();
        let http_version = version_label(resp.version());

        let mut resp_headers = HashMap::new();
        for (k, v) in resp.headers() {
            resp_headers.insert(k.to_string(), v.to_str().unwrap_or("<binary>").to_string());
        }

        let raw = resp.bytes().await.map_err(NoctisError::Http)?;
        let content_type = resp_headers.get("content-type").map(String::as_str);
        let body = decode_body(&gunzip_body(&raw, &resp_headers), content_type);
        let body_md5 = body_md5_hex(&raw);
        // Timed after the body read, not when the headers arrive: a target that
        // streams its reply (unbuffered PHP/CGI, chunked) flushes headers before
        // the slow work runs, so time-based proofs need the full response (#1924).
        let duration_ms = start.elapsed().as_millis() as u64;

        Ok(HttpResult {
            status,
            headers: resp_headers,
            body,
            body_md5,
            duration_ms,
            url: url_final,
            http_version,
        })
    }
}

impl HttpCheck {
    /// The request over HTTP/1.1 on connections the legacy OpenSSL stack opens
    /// (plain TCP for `http://` redirect targets), following redirects like
    /// reqwest does, the whole exchange bounded by the step timeout.
    async fn run_legacy(
        &self,
        method: Method,
        url: &str,
        headers: &IndexMap<String, String>,
        body: Option<&str>,
    ) -> std::result::Result<HttpResult, String> {
        let start = std::time::Instant::now();
        let exchange = async {
            let mut url = reqwest::Url::parse(url).map_err(|e| e.to_string())?;
            let mut method = method;
            let mut body = body.map(|b| b.to_string());
            let mut headers = headers.clone();
            let mut hops = 0;
            loop {
                let resp = legacy_send(&method, &url, &headers, body.as_deref()).await?;
                let status = resp.status().as_u16();
                let next = match resp.headers().get(hyper::header::LOCATION) {
                    Some(loc)
                        if self.follow_redirects
                            && matches!(status, 301 | 302 | 303 | 307 | 308) =>
                    {
                        loc.to_str().ok().and_then(|l| url.join(l).ok())
                    }
                    _ => None,
                };
                let Some(next) = next else {
                    return Ok::<_, String>((resp, url));
                };
                hops += 1;
                if hops > MAX_REDIRECTS {
                    return Err("too many redirects".to_string());
                }
                // reqwest's rules: 303 becomes GET (HEAD stays HEAD), 301/302
                // turn POST into GET; the body goes with the method change.
                if (status == 303 && method != Method::HEAD)
                    || (matches!(status, 301 | 302) && method == Method::POST)
                {
                    method = Method::GET;
                    body = None;
                    headers.retain(|k, _| {
                        ![
                            "content-type",
                            "content-length",
                            "content-encoding",
                            "transfer-encoding",
                        ]
                        .iter()
                        .any(|h| k.eq_ignore_ascii_case(h))
                    });
                }
                // Credentials stay with the origin that was asked for.
                if next.scheme() != url.scheme()
                    || next.host_str() != url.host_str()
                    || next.port_or_known_default() != url.port_or_known_default()
                {
                    headers.retain(|k, _| {
                        ![
                            "authorization",
                            "cookie",
                            "cookie2",
                            "proxy-authorization",
                            "www-authenticate",
                        ]
                        .iter()
                        .any(|h| k.eq_ignore_ascii_case(h))
                    });
                }
                url = next;
            }
        };
        let (resp, final_url) = timeout(self.timeout, exchange)
            .await
            .map_err(|_| "timed out".to_string())??;

        let status = resp.status().as_u16();
        let mut resp_headers = HashMap::new();
        for (k, v) in resp.headers() {
            resp_headers.insert(k.to_string(), v.to_str().unwrap_or("<binary>").to_string());
        }
        let remaining = self.timeout.saturating_sub(start.elapsed());
        let bytes = timeout(remaining, resp.into_body().collect())
            .await
            .map_err(|_| "timed out reading the body".to_string())?
            .map_err(|e| e.to_string())?
            .to_bytes();
        let duration_ms = start.elapsed().as_millis() as u64;
        let content_type = resp_headers.get("content-type").map(String::as_str);
        let body = decode_body(&gunzip_body(&bytes, &resp_headers), content_type);
        Ok(HttpResult {
            status,
            headers: resp_headers,
            body,
            body_md5: body_md5_hex(&bytes),
            duration_ms,
            url: final_url.to_string(),
            http_version: "1.1".to_string(),
        })
    }
}

trait LegacyIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> LegacyIo for T {}

/// One HTTP/1.1 exchange: connect (legacy TLS for https), send, read headers.
async fn legacy_send(
    method: &Method,
    url: &reqwest::Url,
    headers: &IndexMap<String, String>,
    body: Option<&str>,
) -> std::result::Result<hyper::Response<hyper::body::Incoming>, String> {
    let host = url.host_str().ok_or("URL without host")?;
    let port = url.port_or_known_default().ok_or("URL without port")?;
    // IPv6 literals keep their brackets in host_str(); connect needs them off.
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let tcp = TcpStream::connect((bare, port))
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let io: Box<dyn LegacyIo> = match url.scheme() {
        "https" => Box::new(super::legacy_tls::legacy_handshake(tcp, bare).await?),
        "http" => Box::new(tcp),
        other => return Err(format!("unsupported scheme {other}")),
    };
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let target = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    let mut req = hyper::Request::builder()
        .method(method.as_str())
        .uri(target);
    let h = req.headers_mut().ok_or("bad request")?;
    // reqwest's defaults; a step's own headers replace them.
    let host_value = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    if let Ok(v) = HeaderValue::from_str(&host_value) {
        h.insert(hyper::header::HOST, v);
    }
    h.insert(hyper::header::ACCEPT, HeaderValue::from_static("*/*"));
    h.insert(
        hyper::header::USER_AGENT,
        HeaderValue::from_static(DEFAULT_USER_AGENT),
    );
    for (k, v) in headers {
        if let (Ok(name), Ok(value)) = (
            reqwest::header::HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            h.insert(name, value);
        }
    }
    let req = req
        .body(Full::new(Bytes::from(body.unwrap_or("").to_string())))
        .map_err(|e| e.to_string())?;
    sender.send_request(req).await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A reply whose headers and first chunk go out at once and whose last
    /// chunk follows a delay must be timed as a whole (#1924).
    #[tokio::test]
    async fn duration_covers_streamed_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n",
            )
            .await
            .unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(800)).await;
            sock.write_all(b"6\r\n world\r\n0\r\n\r\n").await.unwrap();
            sock.flush().await.unwrap();
        });

        let check = HttpCheck::new(false, true, 10, HttpVersion::Http11).unwrap();
        let res = check
            .run("GET", &format!("http://{addr}/"), &IndexMap::new(), None)
            .await
            .unwrap();
        assert_eq!(res.status, 200);
        assert_eq!(res.body, "hello world");
        // md5("hello world")
        assert_eq!(res.body_md5, "5eb63bbbe01eeed093cb22bb8f5acdc3");
        assert!(
            res.duration_ms >= 700,
            "duration_ms {} stops before the delayed body chunk",
            res.duration_ms
        );
    }

    /// `body_md5` hashes the raw bytes of a binary body, which `body` (lossy
    /// UTF-8) cannot represent; `body` keeps its lossy decoding.
    #[tokio::test]
    async fn body_md5_covers_binary_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\nContent-Length: 4\r\nConnection: close\r\n\r\n\xff\x00\xfe\x80",
            )
            .await
            .unwrap();
            sock.flush().await.unwrap();
        });

        let check = HttpCheck::new(false, true, 10, HttpVersion::Http11).unwrap();
        let res = check
            .run(
                "GET",
                &format!("http://{addr}/f.gif"),
                &IndexMap::new(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(res.body, "\u{fffd}\u{0}\u{fffd}\u{fffd}");
        // md5 of the bytes ff 00 fe 80, not of the replacement characters
        assert_eq!(res.body_md5, md5_of_hex("ff00fe80"));
        assert_ne!(res.body_md5, body_md5_hex(res.body.as_bytes()));
    }

    /// Serve one reply with `content_type` and `body`, return what `run` reads.
    async fn fetch_once(content_type: &str, body: &'static [u8]) -> HttpResult {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(head.as_bytes()).await.unwrap();
            sock.write_all(body).await.unwrap();
            sock.flush().await.unwrap();
        });
        let check = HttpCheck::new(false, true, 10, HttpVersion::Http11).unwrap();
        check
            .run("GET", &format!("http://{addr}/"), &IndexMap::new(), None)
            .await
            .unwrap()
    }

    /// Readmes ending their lines with `\r\r\n` or a lone `\r` must still match
    /// the line-anchored pattern version feeds use.
    #[tokio::test]
    async fn text_body_line_endings_are_normalised() {
        let re = regex::Regex::new(r"(?m)Stable tag:[ \t]*([0-9.]+)[ \t]*\r?$").unwrap();
        for body in [
            &b"=== X ===\r\r\nStable tag: 1.1\r\r\nLicense: GPL\r\r\n"[..],
            b"=== X ===\r\r\r\nStable tag: 1.1\r\r\r\nLicense: GPL\r\r\r\n",
            b"=== X ===\rStable tag: 1.1\rLicense: GPL\r",
        ] {
            let res = fetch_once("text/plain; charset=utf-8", body).await;
            assert_eq!(&re.captures(&res.body).expect("Stable tag")[1], "1.1");
            // the digest stays that of the bytes on the wire
            assert_eq!(res.body_md5, body_md5_hex(body));
        }
    }

    #[tokio::test]
    async fn non_text_body_line_endings_are_kept() {
        let res = fetch_once("application/octet-stream", b"a\r\r\nb\rc").await;
        assert_eq!(res.body, "a\r\r\nb\rc");
    }

    #[test]
    fn decode_body_line_endings() {
        let text = Some("text/html");
        assert_eq!(decode_body(b"a\nb\r\nc", text), "a\nb\r\nc");
        assert_eq!(decode_body(b"a\r\r\nb\r\n\r\nc", text), "a\r\nb\r\n\r\nc");
        assert_eq!(decode_body(b"a\r\rb\r", text), "a\n\nb\n");
        assert_eq!(decode_body(b"a\r\r\n", None), "a\r\n");
        assert_eq!(decode_body(b"a\r\r\n", Some("TEXT/Plain")), "a\r\n");
        assert_eq!(decode_body(b"a\r\r\n", Some("image/png")), "a\r\r\n");
    }

    fn md5_of_hex(hex: &str) -> String {
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        body_md5_hex(&bytes)
    }

    #[test]
    fn forced_gzip_reply_is_decoded() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"{\"type\":\"error\"}").unwrap();
        let body = gz.finish().unwrap();
        let headers = HashMap::from([("content-encoding".to_string(), "gzip".to_string())]);
        assert_eq!(&*gunzip_body(&body, &headers), b"{\"type\":\"error\"}");
        // Without the header, or when it lies, the bytes are untouched.
        assert_eq!(&*gunzip_body(&body, &HashMap::new()), &body[..]);
        assert_eq!(&*gunzip_body(b"plain", &headers), b"plain");
    }

    #[test]
    fn body_md5_known_vectors() {
        assert_eq!(body_md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(body_md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }

    use crate::checks::legacy_tls::test_server::{spawn, Mode};

    /// An HTTPS server rustls cannot handshake with (RSA key exchange only,
    /// or TLS 1.0 only) is still queried, over the legacy stack (#2446).
    #[tokio::test]
    async fn legacy_tls_server_is_queried() {
        for mode in [Mode::RsaKex, Mode::Tls10] {
            let port = spawn(mode).await;
            let check = HttpCheck::new(true, true, 10, HttpVersion::Http11).unwrap();
            let mut headers = IndexMap::new();
            headers.insert("X-Probe".to_string(), "1".to_string());
            let res = check
                .run(
                    "GET",
                    &format!("https://127.0.0.1:{port}/a?b=c"),
                    &headers,
                    None,
                )
                .await
                .unwrap();
            assert_eq!(res.status, 200);
            assert_eq!(
                res.body,
                format!("legacy-ok GET /a?b=c HTTP/1.1\nhost=127.0.0.1:{port}")
            );
            assert_eq!(res.headers.get("x-legacy").map(String::as_str), Some("yes"));
        }
    }

    #[tokio::test]
    async fn legacy_tls_redirects_are_followed() {
        let port = spawn(Mode::RsaKex).await;
        let check = HttpCheck::new(true, true, 10, HttpVersion::Http11).unwrap();
        let res = check
            .run(
                "GET",
                &format!("https://127.0.0.1:{port}/redirect"),
                &IndexMap::new(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(res.status, 200);
        assert!(
            res.body.starts_with("legacy-ok GET /final "),
            "{}",
            res.body
        );
        assert_eq!(res.url, format!("https://127.0.0.1:{port}/final"));

        let check = HttpCheck::new(false, true, 10, HttpVersion::Http11).unwrap();
        let res = check
            .run(
                "GET",
                &format!("https://127.0.0.1:{port}/redirect"),
                &IndexMap::new(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(res.status, 302);
    }

    /// Without `tls_insecure` the step asked for certificate checks, which
    /// the legacy stack does not do: no retry there.
    #[tokio::test]
    async fn legacy_retry_needs_tls_insecure() {
        let port = spawn(Mode::RsaKex).await;
        let check = HttpCheck::new(true, false, 10, HttpVersion::Http11).unwrap();
        let res = check
            .run(
                "GET",
                &format!("https://127.0.0.1:{port}/"),
                &IndexMap::new(),
                None,
            )
            .await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn legacy_post_carries_the_body() {
        let port = spawn(Mode::RsaKex).await;
        let check = HttpCheck::new(true, true, 10, HttpVersion::Http11).unwrap();
        let res = check
            .run(
                "POST",
                &format!("https://127.0.0.1:{port}/p"),
                &IndexMap::new(),
                Some("x=1"),
            )
            .await
            .unwrap();
        assert!(res.body.starts_with("legacy-ok POST /p "), "{}", res.body);
    }

    /// Plain HTTP server that answers one request with its raw text as body.
    async fn echo_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let reply = format!(
                    "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{req}",
                    req.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            }
        });
        port
    }

    /// Every request carries a `User-Agent` (#13147: phpMyFAQ 3.1+ answers 500
    /// without one), over both stacks; a step's own header replaces it.
    #[tokio::test]
    async fn default_user_agent_is_sent_and_overridable() {
        let plain = echo_server().await;
        let legacy = spawn(Mode::RsaKex).await;
        let away = format!("https://127.0.0.1:{legacy}/away?to=http://127.0.0.1:{plain}/landed");
        let check = HttpCheck::new(true, true, 10, HttpVersion::Http11).unwrap();
        for url in [format!("http://127.0.0.1:{plain}/"), away] {
            let res = check
                .run("GET", &url, &IndexMap::new(), None)
                .await
                .unwrap();
            let sent = res.body.to_ascii_lowercase();
            assert!(sent.contains("user-agent: noctis\r\n"), "{sent}");

            let mut headers = IndexMap::new();
            headers.insert("User-Agent".to_string(), "Custom/1.0".to_string());
            let res = check.run("GET", &url, &headers, None).await.unwrap();
            let sent = res.body.to_ascii_lowercase();
            assert!(sent.contains("user-agent: custom/1.0\r\n"), "{sent}");
            assert_eq!(sent.matches("user-agent:").count(), 1, "{sent}");
        }
    }

    /// A legacy-path redirect to another scheme/port drops credentials, and a
    /// 302 turns POST into a body-less GET, as reqwest does.
    #[tokio::test]
    async fn legacy_redirect_to_other_origin_drops_credentials() {
        let port = spawn(Mode::RsaKex).await;
        let plain = echo_server().await;
        let check = HttpCheck::new(true, true, 10, HttpVersion::Http11).unwrap();
        let mut headers = IndexMap::new();
        headers.insert("Authorization".to_string(), "Basic c2VjcmV0".to_string());
        headers.insert("Cookie".to_string(), "sid=secret".to_string());
        headers.insert("Content-Type".to_string(), "text/plain".to_string());
        headers.insert("X-Keep".to_string(), "1".to_string());
        let res = check
            .run(
                "POST",
                &format!("https://127.0.0.1:{port}/away?to=http://127.0.0.1:{plain}/landed"),
                &headers,
                Some("x=1"),
            )
            .await
            .unwrap();
        let echoed = res.body.to_ascii_lowercase();
        assert!(echoed.starts_with("get /landed http/1.1"), "{echoed}");
        assert!(echoed.contains("x-keep: 1"), "{echoed}");
        for gone in ["authorization", "cookie", "content-type", "x=1"] {
            assert!(!echoed.contains(gone), "{gone} kept: {echoed}");
        }
        assert_eq!(res.url, format!("http://127.0.0.1:{plain}/landed"));
    }

    /// A cleartext HTTP/2 server (prior knowledge) that echoes the request's
    /// `range` header and the protocol version it saw.
    async fn h2_server() -> std::net::SocketAddr {
        use hyper::service::service_fn;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let svc = service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                        let range = req
                            .headers()
                            .get("range")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("-")
                            .to_string();
                        let body = format!("{:?}|{range}", req.version());
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                            Bytes::from(body),
                        )))
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(TokioIo::new(sock), svc)
                    .await;
                });
            }
        });
        addr
    }

    #[test]
    fn http_version_parsing() {
        assert_eq!(HttpVersion::parse(None).unwrap(), HttpVersion::Http11);
        assert_eq!(
            HttpVersion::parse(Some("1.1")).unwrap(),
            HttpVersion::Http11
        );
        assert_eq!(HttpVersion::parse(Some("2")).unwrap(), HttpVersion::Http2);
        assert!(HttpVersion::parse(Some("3")).is_err());
        assert!(HttpVersion::parse(Some("2.0")).is_err());
        assert!(HttpVersion::parse(Some("h2")).is_err());
    }

    #[tokio::test]
    async fn http2_request_keeps_range_header_verbatim() {
        let addr = h2_server().await;
        let check = HttpCheck::new(false, true, 10, HttpVersion::Http2).unwrap();
        let mut headers = IndexMap::new();
        headers.insert("Range".to_string(), "bytes=0-,0-".to_string());
        let res = check
            .run("GET", &format!("http://{addr}/"), &headers, None)
            .await
            .unwrap();
        assert_eq!(res.status, 200);
        assert_eq!(res.http_version, "2");
        assert_eq!(res.body, "HTTP/2.0|bytes=0-,0-");
    }

    /// An h2-only step against an HTTP/1.1 server fails instead of falling back.
    #[tokio::test]
    async fn http2_step_fails_against_http11_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        });
        let check = HttpCheck::new(false, true, 5, HttpVersion::Http2).unwrap();
        assert!(check
            .run("GET", &format!("http://{addr}/"), &IndexMap::new(), None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn default_step_reports_http_1_1() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        });
        let check = HttpCheck::new(false, true, 5, HttpVersion::Http11).unwrap();
        let res = check
            .run("GET", &format!("http://{addr}/"), &IndexMap::new(), None)
            .await
            .unwrap();
        assert_eq!(res.http_version, "1.1");
    }

    /// Accepted connections of a keep-alive server after two requests made
    /// with the two checks.
    async fn connections_for(first: HttpCheck, second: HttpCheck) -> usize {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let accepted = std::sync::Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while matches!(sock.read(&mut buf).await, Ok(n) if n > 0) {
                        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                        if sock.write_all(reply).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        for check in [first, second] {
            let r = check
                .run("GET", &url, &IndexMap::new(), None)
                .await
                .unwrap();
            assert_eq!(r.body, "ok");
        }
        accepted.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn steps_with_the_same_settings_reuse_a_connection() {
        let clients = HttpClients::default();
        let check = || clients.check(true, true, 10, HttpVersion::Http11).unwrap();
        assert_eq!(connections_for(check(), check()).await, 1);
    }

    #[tokio::test]
    async fn steps_with_different_settings_do_not_share_one() {
        let clients = HttpClients::default();
        let a = clients.check(true, true, 10, HttpVersion::Http11).unwrap();
        let b = clients.check(false, true, 10, HttpVersion::Http11).unwrap();
        assert_eq!(connections_for(a, b).await, 2);
    }
}
