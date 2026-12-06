#!/usr/bin/env python3
"""Minimal HPE Data Protector Inet (TCP 5555) mock.

Consumers: hp-data-protector/CVE-2016-2004 (EXEC_CMD, opcode "28"),
           hp-data-protector/hp-data-protector-exec-bar-rce (EXEC_BAR, opcode "11").

Pure byte-string simulation of one Inet EXEC_CMD exchange. No subprocess,
exec, eval or file I/O: the "command" is never run, the mock only recognises
the benign perl argument the feed sends and computes its output itself.

Request: [len:4 BE] + fixed Inet header ending in opcode "28" NUL +
"\\perl.exe" NUL " " + <argument> NUL.

vuln:    unauthenticated EXEC_CMD accepted. For the argument
         -eprint(q(<WORD>).(<A>*<B>)) the reply carries the perl stdout
         "<WORD><A*B>" as UTF-16LE after a 0xFFFE mark, like the real agent.
         DP_DELAY_MS delays that reply, like a slow perl start on a loaded
         host (the feed must still collect it on the same socket).
patched: the request is refused; the error frame echoes the argument back
         (so a feed matching on reflected request text would false-positive).

EXEC_BAR (CVE-2013-2347 & co.): [len:4 BE] + 0xFFFE + UTF-16LE fields, each
NUL-terminated and prefixed by a space: "2", "hpdp1", "0", "", "", "ENU", "11",
"EXEC_BAR", ten filler fields, <program>, "", <arguments>.
vuln:    for cmd.exe with the arguments "/c set /a <A>*<B>" the reply carries
         what cmd.exe prints ("<A*B>", no newline) as a UTF-16LE frame, then a
         short completion frame whose length prefix ends in an ASCII digit
         (0x34 = "4"), so a feed that glues frames as text would misread it.
         DP_DELAY_MS delays the reply, as above.
patched: refused; the error frame echoes the arguments back.
"""
import os
import re
import socket
import ssl
import struct
import threading
import time

VULN = os.environ.get("DP_MODE", "patched") == "vuln"
PORT = int(os.environ.get("DP_PORT", "5555"))
DELAY = int(os.environ.get("DP_DELAY_MS", "0")) / 1000.0
# Encrypted Control Communications: the agent expects a cleartext init frame,
# answers it, upgrades the same socket to TLS and only then reads requests.
ENCRYPTED = os.environ.get("DP_ENCRYPTED", "0") == "1"
CERT_FILE = "/certs/server.crt"
KEY_FILE = "/certs/server.key"
INIT_FRAME = bytes.fromhex(
    "fffe3200360037000000200031003000000020003100300030000000"
    "2000390030003000000020003800380000002000"
    "6f006d006e00690064006c006300000020003400" "00000000"
)

EXEC_HEADER = bytes.fromhex("32000101010101010001000100010001010020323800")
PERL = b"\\perl.exe\x00 "
BAR_ARG = re.compile(r"^/c set /a ([0-9]{1,6})\*([0-9]{1,6})$")
PRINT_ARG = re.compile(r"^-eprint\(q\(([A-Za-z0-9]{1,32})\)\.\(([0-9]{1,6})\*([0-9]{1,6})\)\)$")


def frame(text, code):
    body = b"\xff\xfe" + (code + "\x00 " + text).encode("utf-16-le") + b"\x00\x00"
    return struct.pack(">I", len(body)) + body


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def handle(conn):
    try:
        conn.settimeout(10)
        if ENCRYPTED:
            tls = upgrade_encrypted(conn)
            if tls is None:
                return
            conn = tls
        head = recv_exact(conn, 4)
        if len(head) < 4:
            return
        (n,) = struct.unpack(">I", head)
        if n == 0 or n > 65536:
            return
        body = recv_exact(conn, n)
        if body.startswith(b"\xff\xfe"):
            handle_exec_bar(conn, body[2:])
            return
        if not body.startswith(EXEC_HEADER):
            return
        rest = body[len(EXEC_HEADER):]
        if not rest.startswith(PERL):
            return
        arg = rest[len(PERL):].split(b"\x00", 1)[0].decode("ascii", "replace")
        if not VULN:
            conn.sendall(frame("[12:1625] Request denied, unauthenticated EXEC_CMD: " + arg, "12"))
            return
        m = PRINT_ARG.match(arg)
        out = m.group(1) + str(int(m.group(2)) * int(m.group(3))) if m else ""
        time.sleep(DELAY)
        conn.sendall(frame(out + "\n", "9"))
    except OSError:
        pass
    finally:
        conn.close()


def upgrade_encrypted(conn):
    """Init frame -> reply -> TLS handshake on the same socket (None = refuse)."""
    head = recv_exact(conn, 4)
    if len(head) < 4:
        return None
    (n,) = struct.unpack(">I", head)
    if n != len(INIT_FRAME) or recv_exact(conn, n) != INIT_FRAME:
        return None  # a cleartext request is not served in this mode
    conn.sendall(frame("HP Data Protector A.09.00: INET, internal build 105", "0"))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT_FILE, KEY_FILE)
    return ctx.wrap_socket(conn, server_side=True)


def handle_exec_bar(conn, payload):
    fields = [f.strip(" ") for f in payload.decode("utf-16-le", "replace").split("\x00")]
    if len(fields) < 21 or fields[6] != "11" or fields[7] != "EXEC_BAR":
        return
    program, args = fields[18], fields[20].strip()
    if not program.lower().endswith("cmd.exe"):
        return
    if not VULN:
        conn.sendall(frame("[12:1625] Request denied, unauthenticated EXEC_BAR: " + args, "12"))
        return
    m = BAR_ARG.match(args)
    if not m:
        return
    time.sleep(DELAY)
    out = str(int(m.group(1)) * int(m.group(2)))
    body = b"\xff\xfe" + ("9\x00 " + out).encode("utf-16-le")
    conn.sendall(struct.pack(">I", len(body)) + body)
    done = b"\xff\xfe" + "0\x00 EXEC_BAR done".encode("utf-16-le")
    done += b"\x00" * (0x34 - len(done))
    conn.sendall(struct.pack(">I", len(done)) + done)


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
