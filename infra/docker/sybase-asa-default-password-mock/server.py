#!/usr/bin/env python3
"""Sybase SQL Anywhere TDS login mock (default DBA / SQL account).

Reads the 609-byte TDS login frame, then answers with a LOGINACK token (0xAD, ack 5 / version 5) or an error token
(0xAA). Pure protocol simulation.

SYBASE_MODE
  vuln       DBA with the password SQL is acknowledged; any other credentials get an error reply.
  patched    every login gets an error reply.
  acceptall  every login is acknowledged (the feed's wrong-password control must suppress the finding).
"""
import os
import socket
import threading

MODE = os.environ.get("SYBASE_MODE", "patched")
PORT = int(os.environ.get("SYBASE_PORT", "2638"))
LOGIN_LEN = 609
USER_OFF, PASS_OFF = 39, 70


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def reply(ok):
    # TDS header (type 4, last packet, length) + one token: type, 2-byte little-endian length, payload
    if ok:
        token = bytes([0xAD, 0x06, 0x00, 0x05, 0x05, 0x00, 0x00, 0x00, 0x00])
    else:
        token = bytes([0xAA, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00])
    return bytes([0x04, 0x01, 0x00, 8 + len(token), 0x00, 0x00, 0x01, 0x00]) + token


def handle(conn):
    try:
        login = recv_exact(conn, LOGIN_LEN)
        if login is None:
            return
        user = login[USER_OFF:USER_OFF + 30].rstrip(b"\x00")
        pw = login[PASS_OFF:PASS_OFF + 30].rstrip(b"\x00")
        ok = MODE == "acceptall" or (MODE == "vuln" and user == b"DBA" and pw == b"SQL")
        conn.sendall(reply(ok))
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
