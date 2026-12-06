#!/usr/bin/env python3
"""Minimal Western Digital Arkeia arkeiad (TCP 617) mock — CVE-2015-7709.

Consumer: arkeia/CVE-2015-7709.

Pure byte-string simulation. No subprocess, exec, eval or shell: the "command"
is never run. The mock recognises the benign command the feed sends and
produces its effect itself.

Frames (as in the public check/exploit code):
    u16be type | u16be ? | u16be seq | u16be len | len bytes
  0x41 ARKFS login root/root          → 0x60 0x0004 frame (24-byte body)
  0x73                                → 0x60 0x0004 frame
  0x61 session id + "EN"              → 00 43 00 00 00 01 00 00
  0x62 "ARKFS_EXEC_CMD"               → 00 43 00 00 00 02 00 00
  0x63 (21-byte body) then
  0x64 (len = command length) | cmd, then 00 → 0x63 frame + two 0x68 frames

vuln:    no authentication; for
             echo NOCTIS$((<A>+<B>))[; curl -s -m 5 <url> || wget ... <url>]
         the "stdout" NOCTIS<A+B> is put in the first 0x68 frame
         (ARK_OUT=stdout, default) and, when the curl part is present, the
         mock fetches <url> itself (the OOB callback).
         ARK_OUT=echo: blind agent — the 0x68 frame carries the command text
         back instead of its output (the OOB callback still happens).
         ARK_DELAY_MS delays the exec replies (late-read path).
         ARK_GREETING=1 sends nmap's arkeia 0x60 frame right on connect.
patched: login/0x73/0x61 answer as usual, but registering ARKFS_EXEC_CMD
         without authentication is refused with an error frame that echoes the
         function name. No command is accepted, no callback.
"""
import os
import re
import socket
import struct
import threading
import time
import urllib.request

VULN = os.environ.get("ARK_MODE", "patched") == "vuln"
PORT = int(os.environ.get("ARK_PORT", "617"))
OUT = os.environ.get("ARK_OUT", "stdout")  # stdout | echo
DELAY = int(os.environ.get("ARK_DELAY_MS", "0")) / 1000.0
GREETING = os.environ.get("ARK_GREETING", "0") == "1"

# nmap-service-probes NULL-probe signature for arkeia.
HELLO_BODY = b"10\x000\x000\x00852224\x00" + b"\x00" * 10
CMD_RE = re.compile(
    r"^echo NOCTIS\$\(\(([0-9]{1,7})\+([0-9]{1,7})\)\)"
    r"(?:; curl -s -m 5 (http://[A-Za-z0-9.:/_-]{1,200}) \|\| wget -q -T 5 -t 1 -O- (http://[A-Za-z0-9.:/_-]{1,200}))?$"
)


def frame(ftype, b2, seq, body=b""):
    return struct.pack(">HHHH", ftype, b2, seq, len(body)) + body


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def read_frame(conn):
    head = recv_exact(conn, 8)
    if len(head) < 8:
        return None
    ftype, b2, seq, n = struct.unpack(">HHHH", head)
    body = recv_exact(conn, n)
    if len(body) < n:
        return None
    return ftype, b2, seq, body


def handle(conn):
    try:
        conn.settimeout(10)
        if GREETING:
            conn.sendall(frame(0x60, 0x0004, 0, HELLO_BODY))
        state = 0
        while True:
            f = read_frame(conn)
            if f is None:
                return
            ftype, _b2, _seq, body = f
            if ftype == 0x41 and b"ARKFS\x00" in body:
                conn.sendall(frame(0x60, 0x0004, 0, HELLO_BODY))
                state = 1
            elif ftype == 0x73 and state == 1:
                conn.sendall(frame(0x60, 0x0004, 0, HELLO_BODY))
                state = 2
            elif ftype == 0x61 and state == 2 and body.endswith(b"\x00EN" + b"\x00" * 11):
                conn.sendall(frame(0x43, 0, 1))
                state = 3
            elif ftype == 0x62 and state == 3 and body.startswith(b"ARKFS_EXEC_CMD\x00"):
                if not VULN:
                    conn.sendall(frame(0x45, 0, 2, b"ARKFS_EXEC_CMD: authentication required\x00"))
                    return
                conn.sendall(frame(0x43, 0, 2))
                state = 4
            elif ftype == 0x63 and state == 4:
                state = 5  # the 0x64 frame follows, reply after it
            elif ftype == 0x64 and state == 5:
                # 0x64 frame: its length field is the command length; one NUL
                # byte follows the frame.
                recv_exact(conn, 1)
                cmd = body.decode("latin-1")
                m = CMD_RE.match(cmd)
                if DELAY:
                    time.sleep(DELAY)
                if m and OUT == "stdout":
                    out = ("NOCTIS%d\n" % (int(m.group(1)) + int(m.group(2)))).encode()
                elif OUT == "echo":
                    out = cmd.encode("latin-1") + b"\n"
                else:
                    out = b""
                conn.sendall(frame(0x63, 0x0004, 0, b"1\x00"))
                conn.sendall(frame(0x68, 0x0004, 0, out + b"\x00"))
                conn.sendall(frame(0x68, 0x0004, 0, b"0\x00"))
                if m and m.group(3) and m.group(3) == m.group(4):
                    try:
                        urllib.request.urlopen(m.group(3), timeout=5).read()
                    except Exception:
                        pass
                return
            else:
                conn.sendall(frame(0x45, 0, 0, b"unexpected request\x00"))
                return
    except (OSError, ValueError, struct.error):
        pass
    finally:
        time.sleep(0.2)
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
