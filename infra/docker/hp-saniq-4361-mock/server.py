#!/usr/bin/env python3
"""HP SAN/iQ hydra management service (TCP 13838) mock for CVE-2012-4361
(second ping parameter; hp-saniq-hydra-mock serves CVE-2012-2986).

Consumer: hp-saniq/CVE-2012-4361.

Pure byte-string simulation. No subprocess, exec, eval or shell: the "command"
is never run. The mock recognises the benign command the feed sends and
produces its effect itself.

Request:  00*7 01 | u32be len | 00*15 14 ff ff ff ff | command text 00
Reply:    same 32-byte header (length of the answer) | answer text 00

  login:/global$agent/L0CAlu53R/Version "<v>"   → "OK: Login"
  get:/lhn/public/network/ping/<p1>/<p2>/[...]  → ping answer

vuln:    the ping command line is "run through a shell". For
             p2 = |echo NOCTIS$((<A>+<B>))[; u=$(printf '<url>'); (curl ... $u || wget ... $u) >&- 2>&- &] #
         the answer carries NOCTIS<A+B> (HYDRA_OUT=stdout, default) and, when
         the curl part is present, the mock fetches the printf-decoded URL
         itself (the OOB callback). HYDRA_OUT=blind: the answer carries only
         the ping summary (the OOB callback still happens).
         HYDRA_PARAMS=4 (default, SAN/iQ 9.x: address/target/size/count) or 2
         (SAN/iQ 8.x: address/target); a wrong count is answered with
         "incorrect number of parameters specified".
         HYDRA_DELAY_MS delays the ping answer (late-read path).
patched: same login and parameter handling, but a target that is not a plain
         host name / IPv4 address is refused ("invalid parameter"): nothing is
         run, no callback.
Logins with a client version older than the server's (9.0.0) get
"FAILED: Client version too old". HYDRA_LOGIN_EXACT=<x.y.z> accepts only that
client version (an 8.x service refusing the 9.5.0 login: exercises the 8.5.0
login retry).
"""
import os
import re
import socket
import struct
import threading
import time
import urllib.request

VULN = os.environ.get("HYDRA_MODE", "patched") == "vuln"
PORT = int(os.environ.get("HYDRA_PORT", "13838"))
OUT = os.environ.get("HYDRA_OUT", "stdout")  # stdout | blind
PARAMS = int(os.environ.get("HYDRA_PARAMS", "4"))
DELAY = int(os.environ.get("HYDRA_DELAY_MS", "0")) / 1000.0
LOGIN_EXACT = os.environ.get("HYDRA_LOGIN_EXACT", "")

LOGIN_RE = re.compile(r'^login:/global\$agent/L0CAlu53R/Version "([0-9]+)\.([0-9]+)\.([0-9]+)"$')
CMD_RE = re.compile(
    r"^\|echo NOCTIS\$\(\(([0-9]{1,7})\+([0-9]{1,7})\)\)"
    r"(?:; u=\$\(printf '([A-Za-z0-9.\\_-]{1,300})'\); \(curl -s -m 5 \$u \|\| wget -q -T 5 -t 1 -O- \$u\) >&- 2>&- &)? #$"
)
PLAIN_TARGET = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def reply(conn, text):
    body = text.encode("latin-1") + b"\x00"
    head = b"\x00" * 7 + b"\x01" + struct.pack(">I", len(body)) + b"\x00" * 15 + b"\x14\xff\xff\xff\xff"
    conn.sendall(head + body)


def read_request(conn):
    head = recv_exact(conn, 32)
    if len(head) < 32:
        return None
    (n,) = struct.unpack(">I", head[8:12])
    if n > 65536:
        return None
    body = recv_exact(conn, n)
    if len(body) < n:
        return None
    return body.rstrip(b"\x00").decode("latin-1")


def ping(params):
    # params = [address, target, size?, count?]
    if len(params) != PARAMS:
        return "FAILED: incorrect number of parameters specified"
    target = params[1]
    summary = "PING %s 56(84) bytes of data.\n--- ping statistics ---\n1 packets transmitted, 1 received, 0%% packet loss\n"
    if PLAIN_TARGET.match(target):
        return "OK: " + summary % target
    if not VULN:
        return "FAILED: invalid parameter"
    m = CMD_RE.match(target)
    out = summary % params[0]
    if m and OUT == "stdout":
        out = "NOCTIS%d\n" % (int(m.group(1)) + int(m.group(2)))
    if m and m.group(3):
        url = m.group(3).replace("\\057", "/").replace("\\072", ":")
        if url.startswith("http://"):
            try:
                urllib.request.urlopen(url, timeout=5).read()
            except Exception:
                pass
    return "OK: " + out


def handle(conn):
    try:
        conn.settimeout(15)
        logged_in = False
        while True:
            req = read_request(conn)
            if req is None:
                return
            m = LOGIN_RE.match(req)
            if m:
                if LOGIN_EXACT and ".".join(m.groups()) != LOGIN_EXACT:
                    reply(conn, "FAILED: Login failed, client version mismatch")
                elif not LOGIN_EXACT and tuple(int(g) for g in m.groups()) < (9, 0, 0):
                    reply(conn, "FAILED: Client version too old")
                else:
                    logged_in = True
                    reply(conn, "OK: Login")
            elif req.startswith("get:/lhn/public/network/ping/") and logged_in:
                params = req[len("get:/lhn/public/network/ping/"):].rstrip("/").split("/")
                answer = ping(params)
                if DELAY:
                    time.sleep(DELAY)
                reply(conn, answer)
            elif req.startswith("get:"):
                reply(conn, "FAILED: Not logged in")
            else:
                reply(conn, "FAILED: Unknown command")
    except (OSError, ValueError, struct.error):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
