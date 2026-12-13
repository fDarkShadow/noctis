#!/usr/bin/env python3
"""Sybase ASE TDS 4.2 login mock (sa blank password).

Reads the 512-byte login frame, then answers with a reply whose byte 8 is 0xE3 (login acknowledged) or 0xAA
(error). Pure protocol simulation.

SYBASE_MODE
  vuln       sa with an empty password is acknowledged; any other password gets an error reply.
  patched    every login gets an error reply.
  acceptall  every login is acknowledged (the feed's wrong-password control must suppress the finding).
"""
import os
import socket
import threading

MODE = os.environ.get("SYBASE_MODE", "patched")
PORT = int(os.environ.get("SYBASE_PORT", "5000"))
USER_OFF, PASS_OFF = 39, 70


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def reply(token):
    # 04 01 <len> 00 00 01 00 <token> ... 4 version bytes at the end
    body = bytes([0x04, 0x01, 0x00, 0x28, 0x00, 0x00, 0x01, 0x00, token]) + bytes(27) + bytes([12, 5, 0, 0])
    return body


def handle(conn):
    try:
        login = recv_exact(conn, 512)
        if login is None:
            return
        user = login[USER_OFF:USER_OFF + 30].rstrip(b"\x00")
        pw = login[PASS_OFF:PASS_OFF + 30].rstrip(b"\x00")
        ok = MODE == "acceptall" or (MODE == "vuln" and user == b"sa" and pw == b"")
        conn.sendall(reply(0xE3 if ok else 0xAA))
        recv_exact(conn, 71)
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
