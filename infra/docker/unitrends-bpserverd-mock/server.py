#!/usr/bin/env python3
"""Minimal Unitrends UEB bpserverd (TCP 1743, xinetd) mock — CVE-2017-12477.

Consumer: unitrends/CVE-2017-12477.

Pure byte-string simulation. No subprocess, exec, eval or shell: the "command"
is never run. The mock recognises the two benign commands the feed sends and
produces their effect itself.

Session (as reconstructed from the public check/exploit code):
  1. the client connects to TCP 1743; bpserverd sends a 43-byte greeting that
     contains "Connect" and, at bytes 36..40, the "bpd" back-channel port;
  2. the client connects to that back port;
  3. the client sends, on the 1743 socket, one command frame:
        a5 52 00 2d | u32be total_len | u32be 1 | u32be 0x4c |
        u32be cmd_len (=len(cmd)+3) | cmd | 00 00 00
  4. a vulnerable bpserverd runs <cmd> as root without authenticating the
     peer; the command's stdout comes back on the back-channel socket.

vuln:    for  echo NOCTIS$((<A>+<B>)) #  the "stdout" NOCTIS<A+B> is sent on
         the back channel (BPD_OUT=main: on the 1743 socket instead;
         BPD_OUT=none: nothing comes back — a blind target). For
         curl ... <http-url> || wget ... <http-url> #  the mock fetches the URL
         itself (the OOB callback) and returns nothing.
         BPD_DELAY_MS delays the output (late-read path).
patched: the unauthenticated frame is refused; the error message echoes the
         command text back on the 1743 socket (so a feed matching reflected
         request text would false-positive). No callback.
"""
import os
import queue
import re
import socket
import struct
import threading
import time
import urllib.request

VULN = os.environ.get("BPD_MODE", "patched") == "vuln"
PORT = int(os.environ.get("BPD_PORT", "1743"))
BACK_PORT = int(os.environ.get("BPD_BACK_PORT", "41745"))
OUT = os.environ.get("BPD_OUT", "back")  # back | main | none
DELAY = int(os.environ.get("BPD_DELAY_MS", "0")) / 1000.0

MAGIC = b"\xa5\x52\x00\x2d"
ECHO_CMD = re.compile(r"^echo NOCTIS\$\(\(([0-9]{1,6})\+([0-9]{1,6})\)\) #$")
OOB_CMD = re.compile(r"^curl -s -m 5 (http://[A-Za-z0-9.:/_-]{1,200}) \|\| wget -q -T 5 -O- (http://[A-Za-z0-9.:/_-]{1,200}) #$")

back_conns = queue.Queue()


def greeting():
    # 20-byte header + "Connect to port " + 5-digit port + 2 trailing bytes = 43,
    # with the port at bytes 36..40 (the offsets the public code reads).
    text = b"Connect to port" + b" " + str(BACK_PORT).rjust(5, "0").encode() + b"\x00\x00"
    hdr = MAGIC + struct.pack(">IIII", 20 + len(text), 1, 0x4C, len(text))
    return hdr + text


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def read_frame(conn):
    head = recv_exact(conn, 20)
    if len(head) < 20 or not head.startswith(MAGIC):
        return None
    total, _one, op, cmd_len = struct.unpack(">IIII", head[4:20])
    if op != 0x4C or cmd_len < 3 or total != cmd_len + 20 or total > 65536:
        return None
    body = recv_exact(conn, cmd_len)
    if len(body) < cmd_len or body[-3:] != b"\x00\x00\x00":
        return None
    return body[:-3].decode("latin-1")


def handle(conn):
    back = None
    try:
        conn.settimeout(10)
        conn.sendall(greeting())
        cmd = read_frame(conn)
        if cmd is None:
            return
        try:
            back = back_conns.get(timeout=3)
        except queue.Empty:
            back = None
        if not VULN:
            conn.sendall(b"bpserverd: authentication required, rejected command: " + cmd.encode("latin-1") + b"\n")
            return
        m = ECHO_CMD.match(cmd)
        if m:
            out = ("NOCTIS%d\n" % (int(m.group(1)) + int(m.group(2)))).encode()
            if DELAY:
                time.sleep(DELAY)
            if OUT == "main":
                conn.sendall(out)
            elif OUT == "back" and back is not None:
                back.sendall(out)
            return
        m = OOB_CMD.match(cmd)
        if m and m.group(1) == m.group(2):
            try:
                urllib.request.urlopen(m.group(1), timeout=5).read()
            except Exception:
                pass
    except (OSError, ValueError):
        pass
    finally:
        time.sleep(0.2)
        for c in (conn, back):
            if c is not None:
                try:
                    c.close()
                except OSError:
                    pass


def listen(port, on_conn):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        on_conn(c)


def main():
    threading.Thread(target=listen, args=(BACK_PORT, back_conns.put), daemon=True).start()
    listen(PORT, lambda c: threading.Thread(target=handle, args=(c,), daemon=True).start())


if __name__ == "__main__":
    main()
