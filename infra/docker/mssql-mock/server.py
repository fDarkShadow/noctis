#!/usr/bin/env python3
"""Minimal Microsoft SQL Server (TDS 7.x) mock for the default-credentials feed.

Speaks just enough of the TDS protocol on TCP/1433 for
tests/vulnerabilities/mssql/mssql-default-credentials.yaml; the reply frames
are modelled on a real SQL Server 2022 capture.

  PRELOGIN  (0x12)  answers with VERSION 16.0.4096 and ENCRYPTION=ENCRYPT_NOT_SUP
                    (or ENCRYPT_REQ, then closes, in MSSQL_MODE=force_encrypt).
  LOGIN7    (0x10)  decodes the user and the obfuscated password. A known pair
                    gets ENVCHANGE + INFO + LOGINACK + DONE; anything else gets
                    ERROR 18456 "Login failed for user '<u>'." + DONE.
  SQL_BATCH (0x01)  after a login, `SELECT 'NOCTIS'+CAST(<a>+<b> AS varchar(16))`
                    returns a one-row result NOCTIS<a+b>; anything else returns
                    ERROR 102 (syntax).

  MSSQL_MODE=vuln          the pairs in MSSQL_CREDS (comma-separated user:pass,
                           default arcserve_udp:@rcserveP@ssw0rd) log in.
  MSSQL_MODE=patched       no pair logs in (sa has a strong password).
  MSSQL_MODE=accept_any    every password logs in (honeypot / broken auth) —
                           the feed's random-password control must suppress it.
  MSSQL_MODE=force_encrypt PRELOGIN answers ENCRYPT_REQ, then the server waits
                           for a TLS handshake (never comes) — not testable.
  MSSQL_NOQUERY=1          logins work as above, but every SQL batch fails
                           (exercises the LOGINACK-only branch, QoD 75).
"""
import os
import re
import socket
import struct
import threading

MODE = os.environ.get("MSSQL_MODE", "patched")
CREDS = {
    tuple(p.split(":", 1))
    for p in os.environ.get("MSSQL_CREDS", "arcserve_udp:@rcserveP@ssw0rd").split(",")
    if ":" in p
}
NOQUERY = os.environ.get("MSSQL_NOQUERY", "") == "1"
PORT = int(os.environ.get("MSSQL_PORT", "1433"))
SERVER = "NOCTISMOCK"

QUERY_RE = re.compile(r"^SELECT 'NOCTIS'\+CAST\((\d+)\+(\d+) AS varchar\(16\)\)$")


def packet(ptype: int, payload: bytes) -> bytes:
    return bytes([ptype, 0x01]) + struct.pack(">H", len(payload) + 8) + b"\x00\x00\x01\x00" + payload


def us_varchar(s: str) -> bytes:  # B_VARCHAR: 1-byte char count + UTF-16LE
    return bytes([len(s)]) + s.encode("utf-16le")


def us_varchar16(s: str) -> bytes:  # US_VARCHAR: 2-byte char count + UTF-16LE
    return struct.pack("<H", len(s)) + s.encode("utf-16le")


def token(tok: int, body: bytes) -> bytes:
    return bytes([tok]) + struct.pack("<H", len(body)) + body


def info_like(tok: int, number: int, state: int, cls: int, msg: str) -> bytes:
    body = (struct.pack("<I", number) + bytes([state, cls]) + us_varchar16(msg)
            + us_varchar(SERVER) + us_varchar("") + struct.pack("<H", 1))
    return token(tok, body)


def done(status: int = 0, rows: int = 0) -> bytes:
    # TDS 7.1 DONE: status u16, curcmd u16, rowcount u32
    return b"\xfd" + struct.pack("<HHI", status, 0xC1 if rows else 0, rows)


def prelogin_reply(encryption: int) -> bytes:
    # VERSION (6 bytes) + ENCRYPTION (1 byte) + terminator
    hdr = b"\x00" + struct.pack(">HH", 11, 6) + b"\x01" + struct.pack(">HH", 17, 1) + b"\xff"
    data = bytes([16, 0, 0x10, 0x00, 0, 0]) + bytes([encryption])
    return packet(0x04, hdr + data)


def login_ok() -> bytes:
    env_db = token(0xE3, b"\x01" + us_varchar("master") + us_varchar("master"))
    info = info_like(0xAB, 5701, 2, 0, "Changed database context to 'master'.")
    prog = "Microsoft SQL Server"
    ack_body = b"\x01" + struct.pack(">I", 0x71000001) + us_varchar(prog) + bytes([16, 0, 0x10, 0x00])
    loginack = token(0xAD, ack_body)
    env_pkt = token(0xE3, b"\x04" + us_varchar("4096") + us_varchar("4096"))
    return packet(0x04, env_db + info + loginack + env_pkt + done())


def login_failed(user: str) -> bytes:
    err = info_like(0xAA, 18456, 1, 14, f"Login failed for user '{user}'.")
    return packet(0x04, err + done(0x0002))


def query_result(text: str) -> bytes:
    raw = text.encode()
    # COLMETADATA (TDS 7.1): 1 column, UserType u16, BIGVARCHR(16) + collation, no name
    colmeta = (b"\x81" + struct.pack("<H", 1) + struct.pack("<H", 0) + struct.pack("<H", 0x21)
               + b"\xa7" + struct.pack("<H", 16) + bytes.fromhex("0904d00034") + b"\x00")
    row = b"\xd1" + struct.pack("<H", len(raw)) + raw
    return packet(0x04, colmeta + row + done(0x0010, 1))


def query_error() -> bytes:
    err = info_like(0xAA, 102, 1, 15, "Incorrect syntax.")
    return packet(0x04, err + done(0x0002))


def unscramble(b: bytes) -> bytes:
    out = bytearray()
    for x in b:
        x ^= 0xA5
        out.append(((x << 4) & 0xF0) | (x >> 4))
    return bytes(out)


def parse_login7(payload: bytes):
    def field(idx: int, scrambled: bool = False) -> str:
        off, n = struct.unpack_from("<HH", payload, 36 + idx * 4)
        raw = payload[off:off + n * 2]
        if scrambled:
            raw = unscramble(raw)
        return raw.decode("utf-16le", "replace")
    return field(1), field(2, scrambled=True)


def recv_packet(sock: socket.socket):
    hdr = b""
    while len(hdr) < 8:
        chunk = sock.recv(8 - len(hdr))
        if not chunk:
            return None, None
        hdr += chunk
    length = struct.unpack(">H", hdr[2:4])[0]
    body = b""
    while len(body) < length - 8:
        chunk = sock.recv(length - 8 - len(body))
        if not chunk:
            return None, None
        body += chunk
    return hdr[0], body


def accepted(user: str, password: str) -> bool:
    if MODE == "accept_any":
        return True
    if MODE == "vuln":
        return (user, password) in CREDS
    return False


def handle(sock: socket.socket) -> None:
    logged_in = False
    try:
        sock.settimeout(30)
        while True:
            ptype, body = recv_packet(sock)
            if ptype is None:
                return
            if ptype == 0x12:
                if MODE == "force_encrypt":
                    sock.sendall(prelogin_reply(0x03))
                    return
                sock.sendall(prelogin_reply(0x02))
            elif ptype == 0x10:
                try:
                    user, password = parse_login7(body)
                except (struct.error, UnicodeDecodeError):
                    return
                if accepted(user, password):
                    logged_in = True
                    sock.sendall(login_ok())
                else:
                    sock.sendall(login_failed(user))
                    return
            elif ptype == 0x01 and logged_in:
                sql = body.decode("utf-16le", "replace").strip()
                m = QUERY_RE.match(sql)
                if m and not NOQUERY:
                    sock.sendall(query_result("NOCTIS" + str(int(m.group(1)) + int(m.group(2)))))
                else:
                    sock.sendall(query_error())
            else:
                return
    except OSError:
        pass
    finally:
        sock.close()


def main() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(32)
    while True:
        sock, _ = srv.accept()
        threading.Thread(target=handle, args=(sock,), daemon=True).start()


if __name__ == "__main__":
    main()
