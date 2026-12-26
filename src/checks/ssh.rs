use std::io::Read;
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{NoctisError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshResult {
    pub connected: bool,
    pub banner: Option<String>,
    pub server_version: Option<String>,
    pub host_key_algo: Option<String>,
    /// Auth methods advertised by the server for a probe user
    pub auth_methods: Vec<String>,
    /// True when one of the supplied credentials authenticated (ssh_exec only).
    #[serde(default)]
    pub authenticated: bool,
    /// The username that authenticated, if any.
    #[serde(default)]
    pub auth_user: Option<String>,
    /// Captured stdout+stderr of `command`, if one ran.
    #[serde(default)]
    pub exec_output: Option<String>,
    /// Exit status of `command`, if one ran.
    #[serde(default)]
    pub exit_status: Option<i32>,
    pub duration_ms: u64,
}

/// Kex methods a legacy-capable build must offer (see `.cargo/config.toml`).
const LEGACY_KEX: &str = "diffie-hellman-group14-sha1";

/// Cap on the captured output of each stream of a remote command.
const MAX_OUTPUT: usize = 1024 * 1024;

/// Appended to a handshake error when this binary was built without the legacy
/// SSH algorithms (SHA-1 key exchange, ssh-dss): an EOL appliance offering only
/// those cannot be reached, and the operator should know why (#1455).
fn legacy_hint(sess: &ssh2::Session) -> &'static str {
    let has_legacy = sess
        .supported_algs(ssh2::MethodType::Kex)
        .map(|algs| algs.contains(&LEGACY_KEX))
        .unwrap_or(true);
    if has_legacy {
        ""
    } else {
        " (this noctis build lacks the legacy SSH algorithms SHA-1 key exchange / \
         ssh-dss; rebuild with CFLAGS=\"-DLIBSSH2_KEX_SHA1_ENABLE -DLIBSSH2_DSA_ENABLE \
         -DLIBSSH2_RSA_SHA1_ENABLE\")"
    }
}

/// Bounds every blocking libssh2 call by what is left of the step's `timeout_secs`:
/// without it a server that stops answering hangs the step forever.
fn arm(sess: &ssh2::Session, deadline: Instant) -> Result<()> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(NoctisError::Ssh("timeout".into()));
    }
    // libssh2 reads 0 as "no timeout", hence the floor of 1 ms.
    sess.set_timeout(left.as_millis().clamp(1, u32::MAX as u128) as u32);
    Ok(())
}

/// Shuts the socket down at `deadline`. The libssh2 timeout only applies while it
/// waits for data, so a server that keeps sending ignored packets would never hit it.
/// Dropping the value stops the watch.
struct Watchdog(#[allow(dead_code)] mpsc::Sender<()>);

impl Watchdog {
    fn new(tcp: &TcpStream, deadline: Instant) -> Result<Self> {
        let socket = tcp
            .try_clone()
            .map_err(|e| NoctisError::Ssh(format!("socket: {e}")))?;
        let (stop, stopped) = mpsc::channel();
        std::thread::spawn(move || {
            let left = deadline.saturating_duration_since(Instant::now());
            if stopped.recv_timeout(left) == Err(mpsc::RecvTimeoutError::Timeout) {
                let _ = socket.shutdown(Shutdown::Both);
            }
        });
        Ok(Self(stop))
    }
}

/// Append a channel stream to `out` until it ends or `deadline` passes. Returns
/// whether the end was reached; what was read before a failure is kept. Output past
/// `MAX_OUTPUT` is discarded.
fn read_stream(
    sess: &ssh2::Session,
    mut stream: impl Read,
    deadline: Instant,
    out: &mut Vec<u8>,
) -> bool {
    let mut chunk = [0u8; 8192];
    let mut kept = 0;
    loop {
        if arm(sess, deadline).is_err() {
            return false;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return true,
            Ok(n) => {
                let take = n.min(MAX_OUTPUT - kept);
                out.extend_from_slice(&chunk[..take]);
                kept += take;
            }
            Err(_) => return false,
        }
    }
}

pub async fn inspect(
    host: &str,
    port: u16,
    probe_user: &str,
    timeout_secs: u64,
) -> Result<SshResult> {
    let addr = format!("{host}:{port}");
    let timeout = Duration::from_secs(timeout_secs);
    let start = Instant::now();
    let deadline = start + timeout;

    // ssh2 is synchronous; run in a blocking thread
    let _host = host.to_string();
    let probe_user = probe_user.to_string();

    let result = tokio::task::spawn_blocking(move || -> Result<SshResult> {
        let tcp = TcpStream::connect_timeout(
            &addr
                .parse()
                .map_err(|_| NoctisError::Ssh(format!("bad addr: {addr}")))?,
            timeout,
        )
        .map_err(|e| NoctisError::Ssh(format!("connect {addr}: {e}")))?;

        let duration_ms = start.elapsed().as_millis() as u64;

        let mut sess =
            ssh2::Session::new().map_err(|e| NoctisError::Ssh(format!("session: {e}")))?;

        let _watchdog = Watchdog::new(&tcp, deadline)?;
        sess.set_tcp_stream(tcp);
        arm(&sess, deadline)?;
        sess.handshake()
            .map_err(|e| NoctisError::Ssh(format!("handshake: {e}{}", legacy_hint(&sess))))?;

        let banner = sess.banner().map(|b| b.trim().to_string());

        let host_key_algo = sess.host_key().map(|(_, kt)| format!("{kt:?}"));

        arm(&sess, deadline)?;
        let auth_methods = sess
            .auth_methods(&probe_user)
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        Ok(SshResult {
            connected: true,
            banner,
            server_version: None,
            host_key_algo,
            auth_methods,
            authenticated: false,
            auth_user: None,
            exec_output: None,
            exit_status: None,
            duration_ms,
        })
    })
    .await
    .map_err(|e| NoctisError::Ssh(format!("thread: {e}")))?;

    result
}

/// Connect and run the SSH handshake, bounded by `deadline`.
fn open(
    socket: &SocketAddr,
    addr: &str,
    timeout: Duration,
    deadline: Instant,
) -> Result<(ssh2::Session, Watchdog)> {
    let tcp = TcpStream::connect_timeout(socket, timeout)
        .map_err(|e| NoctisError::Ssh(format!("connect {addr}: {e}")))?;
    let mut sess = ssh2::Session::new().map_err(|e| NoctisError::Ssh(format!("session: {e}")))?;
    let watchdog = Watchdog::new(&tcp, deadline)?;
    sess.set_tcp_stream(tcp);
    arm(&sess, deadline)?;
    sess.handshake()
        .map_err(|e| NoctisError::Ssh(format!("handshake: {e}{}", legacy_hint(&sess))))?;
    Ok((sess, watchdog))
}

/// Try each `(user, password)` credential in order; on the first that authenticates,
/// optionally run `command` and capture its stdout+stderr. Credentials are supplied
/// explicitly by the feed (no generated brute-force).
pub async fn exec(
    host: &str,
    port: u16,
    credentials: Vec<(String, String)>,
    command: Option<String>,
    timeout_secs: u64,
) -> Result<SshResult> {
    let addr = format!("{host}:{port}");
    let timeout = Duration::from_secs(timeout_secs);
    let start = Instant::now();
    let deadline = start + timeout;

    let result = tokio::task::spawn_blocking(move || -> Result<SshResult> {
        let socket: SocketAddr = addr
            .parse()
            .map_err(|_| NoctisError::Ssh(format!("bad addr: {addr}")))?;
        let (mut sess, mut _watchdog) = open(&socket, &addr, timeout, deadline)?;

        let banner = sess.banner().map(|b| b.trim().to_string());
        let host_key_algo = sess.host_key().map(|(_, kt)| format!("{kt:?}"));
        let probe_user = credentials
            .first()
            .map(|(u, _)| u.as_str())
            .unwrap_or("root");
        arm(&sess, deadline)?;
        let auth_methods = sess
            .auth_methods(probe_user)
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let mut out = SshResult {
            connected: true,
            banner,
            server_version: None,
            host_key_algo,
            auth_methods,
            authenticated: false,
            auth_user: None,
            exec_output: None,
            exit_status: None,
            duration_ms: start.elapsed().as_millis() as u64,
        };

        for (i, (user, pass)) in credentials.iter().enumerate() {
            // One connection per attempt: servers hang up when the user name changes
            // (OpenSSH) or after a few failures (MaxAuthTries).
            if i > 0 {
                // A server throttling repeated logins refuses for a while: wait and
                // retry, and say how far the list got if it never lets us back in.
                let mut wait = Duration::from_secs(2);
                (sess, _watchdog) = loop {
                    match open(&socket, &addr, timeout, deadline) {
                        Ok(c) => break c,
                        Err(_)
                            if wait <= Duration::from_secs(8)
                                && Instant::now() + wait < deadline =>
                        {
                            std::thread::sleep(wait);
                            wait *= 2;
                        }
                        Err(e) => {
                            return Err(NoctisError::Ssh(format!(
                                "gave up after {i} of {} credentials: {e}",
                                credentials.len()
                            )))
                        }
                    }
                };
            }
            arm(&sess, deadline)?;
            if sess.userauth_password(user, pass).is_ok() && sess.authenticated() {
                out.authenticated = true;
                out.auth_user = Some(user.clone());
                break;
            }
        }
        if !out.authenticated {
            // A login that ran out of time is not a rejected login.
            arm(&sess, deadline)?;
        }

        if out.authenticated {
            if let Some(cmd) = &command {
                arm(&sess, deadline)?;
                if let Ok(mut channel) = sess.channel_session() {
                    arm(&sess, deadline)?;
                    if channel.exec(cmd).is_ok() {
                        let mut buf = Vec::new();
                        let complete = read_stream(&sess, &mut channel, deadline, &mut buf)
                            && read_stream(&sess, channel.stderr(), deadline, &mut buf);
                        // A command cut short still reports what it printed.
                        if complete || !buf.is_empty() {
                            out.exec_output = Some(String::from_utf8_lossy(&buf).into_owned());
                        }
                        // A server slow to close the channel only costs the exit status.
                        if complete && arm(&sess, deadline).is_ok() && channel.wait_close().is_ok()
                        {
                            out.exit_status = channel.exit_status().ok();
                        }
                    }
                }
                if out.exec_output.is_none() {
                    // Fail the step when the command gave nothing for lack of time.
                    arm(&sess, deadline)?;
                }
            }
        }

        out.duration_ms = start.elapsed().as_millis() as u64;
        Ok(out)
    })
    .await
    .map_err(|e| NoctisError::Ssh(format!("thread: {e}")))?;

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> SshResult {
        SshResult {
            connected: true,
            banner: Some("SSH-2.0-OpenSSH_7.4".into()),
            server_version: None,
            host_key_algo: None,
            auth_methods: vec!["password".into(), "publickey".into()],
            authenticated: true,
            auth_user: Some("root".into()),
            exec_output: Some("uid=0(root) gid=0(root)".into()),
            exit_status: Some(0),
            duration_ms: 12,
        }
    }

    #[test]
    fn result_exposes_exec_fields_to_feeds() {
        let v = serde_json::to_value(sample()).unwrap();
        assert_eq!(v["authenticated"], serde_json::json!(true));
        assert_eq!(v["auth_user"], serde_json::json!("root"));
        assert_eq!(
            v["exec_output"],
            serde_json::json!("uid=0(root) gid=0(root)")
        );
        assert_eq!(v["exit_status"], serde_json::json!(0));
    }

    /// The legacy algorithms are compiled into the vendored libssh2 only when
    /// `.cargo/config.toml` passes its `-D` flags through CFLAGS (#1455). Without
    /// them the handshake with EOL appliances fails and SSH steps report nothing.
    #[test]
    fn legacy_algorithms_compiled_in() {
        let sess = ssh2::Session::new().unwrap();
        let kex = sess.supported_algs(ssh2::MethodType::Kex).unwrap();
        for m in [
            "diffie-hellman-group1-sha1",
            LEGACY_KEX,
            "diffie-hellman-group-exchange-sha1",
            // modern methods stay available
            "curve25519-sha256",
            "diffie-hellman-group14-sha256",
        ] {
            assert!(kex.contains(&m), "kex {m} missing from {kex:?}");
        }
        let hostkey = sess.supported_algs(ssh2::MethodType::HostKey).unwrap();
        for m in ["ssh-dss", "ssh-rsa", "rsa-sha2-256", "ssh-ed25519"] {
            assert!(
                hostkey.contains(&m),
                "host key {m} missing from {hostkey:?}"
            );
        }
        assert_eq!(legacy_hint(&sess), "");
    }

    /// A server that sends `greeting` and then nothing, keeping the connection open.
    fn mute_server(greeting: &'static [u8]) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for mut stream in listener.incoming().flatten() {
                use std::io::Write;
                let _ = stream.write_all(greeting);
                held.push(stream);
            }
        });
        port
    }

    #[tokio::test]
    async fn a_server_that_stops_answering_fails_the_step() {
        for greeting in [&b""[..], &b"SSH-2.0-mute\r\n"[..]] {
            let port = mute_server(greeting);
            let creds = vec![("root".to_string(), "x".to_string())];
            let limit = Duration::from_secs(10);
            let exec = exec("127.0.0.1", port, creds, Some("id".into()), 1);
            assert!(tokio::time::timeout(limit, exec).await.unwrap().is_err());
            let inspect = inspect("127.0.0.1", port, "probe", 1);
            assert!(tokio::time::timeout(limit, inspect).await.unwrap().is_err());
        }
    }

    #[test]
    fn exec_fields_default_when_absent() {
        // A legacy/inspect-style result deserializes with the new fields defaulted.
        let json = r#"{"connected":true,"banner":null,"server_version":null,
            "host_key_algo":null,"auth_methods":[],"duration_ms":3}"#;
        let r: SshResult = serde_json::from_str(json).unwrap();
        assert!(!r.authenticated);
        assert!(r.auth_user.is_none());
        assert!(r.exec_output.is_none());
        assert!(r.exit_status.is_none());
    }
}
