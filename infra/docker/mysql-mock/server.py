#!/usr/bin/env python3
"""Minimal MySQL wire-protocol mock for CVE-2012-2122 (MySQL / MariaDB auth bypass).

The real vulnerability: on some MySQL/MariaDB builds, check_scramble() returns
the result of memcmp() cast to `char`. With an optimised (SSE) memcmp the int
returned for a mismatch can be any value, so roughly 1 time in 256 its low byte
is 0 and a *wrong* password is accepted. The scramble is random per connection,
so a client that simply reconnects with the same wrong password logs in after
~256 attempts on average.

This mock speaks just enough of the protocol for the detection feed:

  greeting  protocol-10 handshake, server version from MYSQL_VERSION
            (default 5.5.23 — inside the vulnerable range)
  auth      HandshakeResponse41; the account `root` has a secret password
            nobody knows. A wrong password gets ERR 1045 and the connection is
            closed, like a real server.
  query     after a successful login, COM_QUERY `SELECT CONCAT('a','b',...)`
            returns a one-row text resultset with the concatenation; anything
            else returns ERR 1064. COM_QUIT closes.

  MYSQL_MODE=vuln     a wrong password is accepted on every 256th auth attempt
                      (deterministic stand-in for the 1/256 memcmp truncation,
                      so the TP test never flakes).
  MYSQL_MODE=patched  a wrong password is never accepted (fixed / official build).

MYSQL_ACCEPT_CREDS=user:password (comma separated list) makes the server accept a
correct mysql_native_password login for those accounts (a default-credentials
stand-in, CVE-2012-3951 Scrutinizer); the token is checked against the greeting's
salt, a wrong password still gets ERR 1045. Unset by default.

MYSQL_GREETING_ERROR=1 makes the server answer every connection with an ERR
packet instead of a greeting ("Host ... is blocked"), like a blocked client.
"""
import hashlib
import os
import re
import socket
import struct
import threading

VULN_MODE = os.environ.get("MYSQL_MODE", "patched") == "vuln"
VERSION = os.environ.get("MYSQL_VERSION", "5.5.23")
GREETING_ERROR = os.environ.get("MYSQL_GREETING_ERROR", "") == "1"
PORT = int(os.environ.get("MYSQL_PORT", "3306"))
BYPASS_EVERY = 256
ACCEPT_CREDS = dict(
    c.split(":", 1) for c in os.environ.get("MYSQL_ACCEPT_CREDS", "").split(",") if ":" in c
)

_lock = threading.Lock()
_auth_attempts = 0


def packet(seq: int, payload: bytes) -> bytes:
    return struct.pack("<I", len(payload))[:3] + bytes([seq & 0xFF]) + payload


def lenenc_str(s: bytes) -> bytes:
    assert len(s) < 251
    return bytes([len(s)]) + s


def err_payload(code: int, state: bytes, msg: str) -> bytes:
    return b"\xff" + struct.pack("<H", code) + b"#" + state + msg.encode()


def new_scramble() -> bytes:
    return os.urandom(20).translate(bytes(range(1, 256)) + b"\x01")


def native_token_ok(user: str, token: bytes, scramble: bytes) -> bool:
    """mysql_native_password: token = SHA1(pw) XOR SHA1(salt + SHA1(SHA1(pw)))."""
    pw = ACCEPT_CREDS.get(user)
    if pw is None:
        return False
    h1 = hashlib.sha1(pw.encode()).digest()
    h3 = hashlib.sha1(scramble + hashlib.sha1(h1).digest()).digest()
    return token == bytes(a ^ b for a, b in zip(h1, h3))


def greeting(conn_id: int, scramble: bytes) -> bytes:
    p = b"\x0a" + VERSION.encode() + b"\x00"
    p += struct.pack("<I", conn_id)
    p += scramble[:8] + b"\x00"
    p += struct.pack("<H", 0xF7FF)       # capabilities (low)
    p += b"\x21"                           # charset utf8_general_ci
    p += struct.pack("<H", 0x0002)       # status: autocommit
    p += struct.pack("<H", 0x000F)       # capabilities (high) incl. PLUGIN_AUTH
    p += bytes([21]) + b"\x00" * 10
    p += scramble[8:] + b"\x00"
    p += b"mysql_native_password\x00"
    return packet(0, p)


def recv_packet(sock):
    hdr = b""
    while len(hdr) < 4:
        chunk = sock.recv(4 - len(hdr))
        if not chunk:
            return None, None
        hdr += chunk
    length = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
    body = b""
    while len(body) < length:
        chunk = sock.recv(length - len(body))
        if not chunk:
            return None, None
        body += chunk
    return hdr[3], body


def parse_auth(body: bytes):
    """Return (user, token) from a HandshakeResponse41."""
    if len(body) < 33:
        return None, b""
    rest = body[32:]
    user, _, rest = rest.partition(b"\x00")
    if not rest:
        return user.decode(errors="replace"), b""
    tlen = rest[0]
    return user.decode(errors="replace"), rest[1:1 + tlen]


def wrong_password_accepted() -> bool:
    global _auth_attempts
    with _lock:
        _auth_attempts += 1
        n = _auth_attempts
    return VULN_MODE and n % BYPASS_EVERY == 0


def resultset(value: bytes) -> bytes:
    coldef = (
        lenenc_str(b"def") + lenenc_str(b"") + lenenc_str(b"") + lenenc_str(b"")
        + lenenc_str(b"c") + lenenc_str(b"") + b"\x0c"
        + struct.pack("<H", 0x21) + struct.pack("<I", 255) + b"\xfd"
        + struct.pack("<H", 0) + b"\x1f" + b"\x00\x00"
    )
    eof = b"\xfe\x00\x00\x02\x00"
    return (
        packet(1, b"\x01") + packet(2, coldef) + packet(3, eof)
        + packet(4, lenenc_str(value)) + packet(5, eof)
    )


CONCAT_RE = re.compile(r"^\s*SELECT\s+CONCAT\((.*)\)\s*;?\s*$", re.I | re.S)


def run_query(sql: str):
    m = CONCAT_RE.match(sql)
    if not m:
        return None
    parts = re.findall(r"'([^']*)'", m.group(1))
    return "".join(parts).encode()


def handle(sock, conn_id):
    try:
        sock.settimeout(10)
        if GREETING_ERROR:
            sock.sendall(packet(0, err_payload(
                1129, b"HY000",
                "Host '127.0.0.1' is blocked because of many connection errors")))
            return
        scramble = new_scramble()
        sock.sendall(greeting(conn_id, scramble))
        seq, body = recv_packet(sock)
        if body is None:
            return
        user, token = parse_auth(body)
        if not (native_token_ok(user, token, scramble) or wrong_password_accepted()):
            sock.sendall(packet(seq + 1, err_payload(
                1045, b"28000",
                f"Access denied for user '{user}'@'localhost' (using password: YES)")))
            return
        sock.sendall(packet(seq + 1, b"\x00\x00\x00\x02\x00\x00\x00"))
        while True:
            seq, body = recv_packet(sock)
            if body is None or not body or body[0] == 0x01:   # EOF / COM_QUIT
                return
            if body[0] != 0x03:                                # not COM_QUERY
                sock.sendall(packet(1, err_payload(1047, b"08S01", "Unknown command")))
                continue
            value = run_query(body[1:].decode(errors="replace"))
            if value is None:
                sock.sendall(packet(1, err_payload(
                    1064, b"42000", "You have an error in your SQL syntax")))
            else:
                sock.sendall(resultset(value))
    except OSError:
        pass
    finally:
        try:
            sock.close()
        except OSError:
            pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(64)
    conn_id = 0
    while True:
        sock, _ = srv.accept()
        conn_id += 1
        threading.Thread(target=handle, args=(sock, conn_id), daemon=True).start()


if __name__ == "__main__":
    main()
