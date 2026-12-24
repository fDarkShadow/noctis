#!/usr/bin/env python3
"""Mock of Bitnami Pgpool on the PostgreSQL wire protocol (CVE-2025-22248).

PGPOOL_MODE
  vuln      repmgr is trusted: a session opens, SHOW pool_version answers.
  patched   AuthenticationSASL: a password is required (fixed image).
  postgres  A plain PostgreSQL trusting repmgr: SHOW pool_version is an unknown parameter.
  trust_all Pgpool letting every user in without a password (not this flaw).
  echo      Accepts the session, then sends the query back.
  other     Not PostgreSQL: closes the connection silently.
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("PGPOOL_MODE", "patched")


def msg(t, payload=b""):
    return t + struct.pack(">I", len(payload) + 4) + payload


def read(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise OSError("closed")
        data += chunk
    return data


def handle(conn):
    try:
        conn.settimeout(20)
        length = struct.unpack(">I", read(conn, 4))[0]
        if not 8 <= length <= 4096 or MODE == "other":
            return
        startup = read(conn, length - 4)
        if MODE == "patched" or (MODE != "trust_all" and b"user\x00repmgr\x00" not in startup):
            conn.sendall(msg(b"R", struct.pack(">I", 10) + b"SCRAM-SHA-256\x00\x00"))
            return
        conn.sendall(msg(b"R", struct.pack(">I", 0)) + msg(b"S", b"server_version\x0016.6\x00") + msg(b"Z", b"I"))
        kind = read(conn, 1)
        query = read(conn, struct.unpack(">I", read(conn, 4))[0] - 4)
        if MODE == "echo":
            conn.sendall(kind + struct.pack(">I", len(query) + 4) + query)
        elif MODE in ("vuln", "trust_all") and query == b"SHOW pool_version\x00":
            column = b"pool_version\x00" + struct.pack(">IHIhih", 0, 0, 25, -1, 0, 0)
            value = b"4.5.5 (hotooriboshi)"
            conn.sendall(msg(b"T", struct.pack(">H", 1) + column)
                         + msg(b"D", struct.pack(">HI", 1, len(value)) + value)
                         + msg(b"C", b"SELECT 1\x00") + msg(b"Z", b"I"))
        else:
            conn.sendall(msg(b"E", b'SERROR\x00C42704\x00Munrecognized configuration parameter "pool_version"\x00\x00')
                         + msg(b"Z", b"I"))
        conn.recv(64)
    except OSError:
        pass
    finally:
        conn.close()


def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", int(os.environ.get("PGPOOL_PORT", "5432"))))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
