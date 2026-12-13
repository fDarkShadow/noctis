#!/usr/bin/env python3
"""Firebird wire protocol mock (gds_db, TCP 3050) — default SYSDBA/masterkey credentials.

Understands op_connect (protocol version 10) and op_attach with a database parameter block carrying
isc_dpb_user_name / isc_dpb_password in clear, as protocol 10 clients send them. It never opens a database: an
attach that passes the credential check fails on the file with an I/O error (isc_io_error).

FIREBIRD_MODE:
  vuln       SYSDBA/masterkey is a valid login; any other login gets isc_login
  patched    SYSDBA's password was changed: masterkey gets isc_login like every other password
  filefirst  the file is looked up before the credentials: every attach gets the I/O error
  anyuser    every attach succeeds (a server that never validates logins)
  reject     answers op_connect with op_reject
  other      not Firebird: sends text and closes
  silent     accepts the connection and sends nothing
FIREBIRD_PORT  listening port (default 3050)
"""
import os
import socket
import struct
import threading
import time

MODE = os.environ.get("FIREBIRD_MODE", "patched")
PORT = int(os.environ.get("FIREBIRD_PORT", "3050"))
ISC_LOGIN = 335544472
ISC_IO_ERROR = 335544344


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise OSError("closed")
        buf += chunk
    return buf


def u32(conn):
    return struct.unpack(">I", recv_exact(conn, 4))[0]


def xdr_bytes(conn):
    n = u32(conn)
    data = recv_exact(conn, n)
    recv_exact(conn, (4 - n % 4) % 4)
    return data


def xdr(data):
    return struct.pack(">I", len(data)) + data + b"\x00" * ((4 - len(data) % 4) % 4)


def response(codes, strings=()):
    sv = b""
    for c in codes:
        sv += struct.pack(">II", 1, c)
    for s in strings:
        sv += struct.pack(">I", 2) + xdr(s)
    sv += struct.pack(">I", 0)
    return struct.pack(">I", 9) + struct.pack(">I", 0) + b"\x00" * 8 + xdr(b"") + sv


def parse_dpb(dpb):
    user = pw = None
    i = 1  # version byte
    while i + 1 < len(dpb):
        tag, ln = dpb[i], dpb[i + 1]
        val = dpb[i + 2:i + 2 + ln]
        if tag == 28:
            user = val.decode("latin-1")
        elif tag == 29:
            pw = val.decode("latin-1")
        i += 2 + ln
    return user, pw


def handle(conn):
    try:
        if MODE == "silent":
            time.sleep(3)
            return
        if MODE == "other":
            conn.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
            return
        if u32(conn) != 1:
            return
        u32(conn)           # op_attach
        u32(conn)           # connect version
        u32(conn)           # architecture
        xdr_bytes(conn)     # file name
        n = u32(conn)
        xdr_bytes(conn)     # uid
        recv_exact(conn, 20 * n)
        if MODE == "reject":
            conn.sendall(struct.pack(">I", 4))
            return
        conn.sendall(struct.pack(">IIII", 3, 10, 1, 2))   # op_accept, version 10, generic, ptype 2
        if u32(conn) != 19:
            return
        u32(conn)
        fname = xdr_bytes(conn)
        user, pw = parse_dpb(xdr_bytes(conn))
        ok = (user or "").upper() == "SYSDBA" and pw == "masterkey" and MODE == "vuln"
        if MODE == "filefirst":
            ok = True
        if MODE == "anyuser":
            conn.sendall(struct.pack(">I", 9) + struct.pack(">I", 1) + b"\x00" * 8 + xdr(b"") + struct.pack(">I", 0))
        elif ok:
            conn.sendall(response([ISC_IO_ERROR], [b"open", fname]))
        else:
            conn.sendall(response([ISC_LOGIN]))
        time.sleep(1)
    except OSError:
        pass
    finally:
        conn.close()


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
