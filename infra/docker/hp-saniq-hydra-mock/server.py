#!/usr/bin/env python3
"""Minimal HP SAN/iQ hydra management service (TCP 13838) mock.

Consumer: hp-saniq/CVE-2012-2986.

Pure byte-string simulation. No subprocess, exec, eval or shell: the "command"
is never run. The mock recognises the benign command the feed injects and
produces its output itself.

Request frame (public exploit code):
    00 00 00 00 00 00 00 01 | u32be len(cmd + NUL) | 15 x 00 | 14 ff ff ff ff |
    cmd | 00
Reply frame: the same 32-byte header with the reply length, then text + NUL.

  login:/global$agent/L0CAlu53R/Version "9.5.0"  → "OK: Login"
  any other password                              → "FAILED: Login ..."
  another Version                                 → "FAILED: ... version ..."
  get:/lhn/public/network/ping/<p1>/<p2>/<p3>/<p4>/ (after login)
                                                  → simulated ping output

Environment:
  HYDRA_MODE=vuln     global$agent/L0CAlu53R logs in; for a value of the form
                      <x>|echo NOCTIS$((<A>+<B>)) # in one of the injectable
                      positions (HYDRA_INJECT, default "1,3,4") the "shell"
                      output NOCTIS<A+B> follows the ping output.
  HYDRA_MODE=patched  the hard-coded account is gone: every login FAILED.
  HYDRA_INJECT        comma list of injectable positions; "none" = metachars
                      are rejected (login works, ping output only).
  HYDRA_ANYPASS=1     every password logs in (no real account check).
  HYDRA_VERSION       version the appliance accepts (default 9.5.0).
  HYDRA_DELAY_MS      delay before the ping reply (late-read path).
  HYDRA_PORT          listen port (default 13838).
"""
import os
import re
import socket
import struct
import threading
import time

VULN = os.environ.get("HYDRA_MODE", "patched") == "vuln"
PORT = int(os.environ.get("HYDRA_PORT", "13838"))
INJECT = os.environ.get("HYDRA_INJECT", "1,3,4")
INJECTABLE = set() if INJECT == "none" else {int(p) for p in INJECT.split(",") if p}
ANYPASS = os.environ.get("HYDRA_ANYPASS", "0") == "1"
VERSION = os.environ.get("HYDRA_VERSION", "9.5.0")
DELAY = int(os.environ.get("HYDRA_DELAY_MS", "0")) / 1000.0

LOGIN_RE = re.compile(r'^login:/([^/]*)/([^/]*)/Version "([^"]*)"$')
PING_RE = re.compile(r"^get:/lhn/public/network/ping/([^/]*)/([^/]*)/([^/]*)/([^/]*)/$")
INJ_RE = re.compile(r"^[0-9.]*\|echo NOCTIS\$\(\(([0-9]{1,7})\+([0-9]{1,7})\)\) #$")
PING_OUT = (
    "PING 127.0.0.1 (127.0.0.1) 64(92) bytes of data.\n"
    "72 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.031 ms\n\n"
    "--- 127.0.0.1 ping statistics ---\n"
    "1 packets transmitted, 1 received, 0% packet loss, time 0ms\n"
)


def reply(text):
    body = text.encode("latin-1") + b"\x00"
    head = b"\x00" * 7 + b"\x01" + struct.pack(">I", len(body)) + b"\x00" * 15 + b"\x14\xff\xff\xff\xff"
    return head + body


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def read_request(conn):
    head = recv_exact(conn, 32)
    if len(head) < 32 or head[:8] != b"\x00" * 7 + b"\x01":
        return None
    (n,) = struct.unpack(">I", head[8:12])
    if n == 0 or n > 4096:
        return None
    body = recv_exact(conn, n)
    if len(body) < n:
        return None
    return body.rstrip(b"\x00").decode("latin-1")


def handle(conn):
    try:
        conn.settimeout(10)
        logged_in = False
        while True:
            cmd = read_request(conn)
            if cmd is None:
                return
            m = LOGIN_RE.match(cmd)
            if m:
                user, password, version = m.groups()
                if version != VERSION:
                    conn.sendall(reply('FAILED: Login: version "%s" does not match "%s"' % (version, VERSION)))
                elif VULN and user == "global$agent" and (password == "L0CAlu53R" or ANYPASS):
                    logged_in = True
                    conn.sendall(reply("OK: Login"))
                else:
                    conn.sendall(reply("FAILED: Login: invalid user name or password"))
                continue
            m = PING_RE.match(cmd)
            if m and logged_in:
                out = PING_OUT
                for pos in INJECTABLE:
                    im = INJ_RE.match(m.group(pos))
                    if im:
                        out += "NOCTIS%d\n" % (int(im.group(1)) + int(im.group(2)))
                        break
                else:
                    if any("|" in v or ";" in v for v in m.groups()):
                        out = "FAILED: invalid parameter"
                if DELAY:
                    time.sleep(DELAY)
                conn.sendall(reply("OK: " + out))
                continue
            conn.sendall(reply("FAILED: permission denied" if not logged_in else "FAILED: unknown command"))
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
