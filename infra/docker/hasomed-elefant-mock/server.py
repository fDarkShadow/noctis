#!/usr/bin/env python3
"""Firebird wire protocol mock (TCP 3050) holding a HASOMED Elefant database.

Understands op_connect (protocol 10), op_attach with a clear-text password and op_detach, with the reply
bytes a Firebird 2.5 server sends.

ELEFANT_MODE:
  vuln       SYSDBA/masterkey opens C:\\Elefant1\\ELEFANT.gdb
  patched    the password was changed: every attach gets isc_login
  noelefant  default password, but no Elefant database: I/O error on the file
  anyuser    every attach succeeds (a server that never validates logins)
  other      not Firebird: sends text and closes
"""
import os
import socket
import struct
import threading
import time

MODE = os.environ.get("ELEFANT_MODE", "patched")
PORT = int(os.environ.get("ELEFANT_PORT", "3050"))
ISC_LOGIN = 335544472
ISC_IO_ERROR = 335544344
# op_response, handle 0, blob id, empty data, status vector [isc_arg_gds, 0, end]
SUCCESS = struct.pack(">II", 9, 0) + bytes(12) + struct.pack(">III", 1, 0, 0)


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
        conn.sendall(struct.pack(">IIII", 3, 10, 1, 2))   # op_accept, version 10, generic, ptype 2
        if u32(conn) != 19:
            return
        u32(conn)
        fname = xdr_bytes(conn)
        user, pw = parse_dpb(xdr_bytes(conn))
        login = (user or "").upper() == "SYSDBA" and pw == "masterkey" and MODE in ("vuln", "noelefant")
        if MODE == "anyuser" or (login and MODE == "vuln" and fname == b"C:\\Elefant1\\ELEFANT.gdb"):
            conn.sendall(SUCCESS)
            if u32(conn) == 21:   # op_detach
                u32(conn)
                conn.sendall(SUCCESS)
        elif login:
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
