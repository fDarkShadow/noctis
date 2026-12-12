#!/usr/bin/env python3
"""PostgreSQL wire-protocol mock (startup handshake only).

PG_MODE
  trust    AuthenticationOk, ParameterStatus, BackendKeyData, ReadyForQuery (trust authentication).
  scram    AuthenticationSASL: a password is required.
  md5      AuthenticationMD5Password: a password is required.
  norole   AuthenticationOk then a FATAL "role does not exist" error: no session is opened.
  other    Not PostgreSQL: closes the connection silently.
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("PG_MODE", "scram")
PORT = int(os.environ.get("PG_PORT", "5432"))


def msg(t, payload=b""):
    return t + struct.pack(">I", len(payload) + 4) + payload


def handle(conn):
    try:
        data = conn.recv(4096)
        if len(data) < 8 or MODE == "other":
            return
        if MODE == "trust":
            out = msg(b"R", struct.pack(">I", 0))
            out += msg(b"S", b"server_version\x0014.5\x00")
            out += msg(b"K", struct.pack(">II", 1234, 5678))
            out += msg(b"Z", b"I")
        elif MODE == "norole":
            out = msg(b"R", struct.pack(">I", 0))
            out += msg(b"E", b'SFATAL\x00C28000\x00Mrole "postgres" does not exist\x00\x00')
        elif MODE == "md5":
            out = msg(b"R", struct.pack(">I", 5) + b"\x01\x02\x03\x04")
        else:
            out = msg(b"R", struct.pack(">I", 10) + b"SCRAM-SHA-256\x00\x00")
        conn.sendall(out)
        conn.recv(4096)
    except OSError:
        pass
    finally:
        conn.close()


def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
