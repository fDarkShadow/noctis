#!/usr/bin/env python3
"""Sybase ASE TCP listener mock (TDS 4.2): rejects every login.

Reads the 512-byte login frame, then the language packet, and answers with a TDS reply carrying a
"Login failed." error message.

SYBLD_MODE
  vuln     replies with an error token whose message is "Login failed."
  patched  replies with a plain text banner instead (not a Sybase listener)
  silent   reads the login and says nothing
"""
import os
import socket
import threading

MODE = os.environ.get("SYBLD_MODE", "patched")
PORT = int(os.environ.get("SYBLD_PORT", "5000"))


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def error_reply(msg):
    text = msg.encode()
    tok = bytes([0xAA]) + len(text + bytes(10)).to_bytes(2, "little") + (4002).to_bytes(4, "little") + bytes([1, 14, len(text)]) + text
    return bytes([0x04, 0x01]) + (8 + len(tok)).to_bytes(2, "big") + bytes([0, 0, 1, 0]) + tok


def handle(conn):
    try:
        conn.settimeout(5)
        if recv_exact(conn, 512) is None:
            return
        if MODE == "vuln":
            conn.sendall(error_reply("Login failed."))
        elif MODE == "patched":
            conn.sendall(b"220 hello\r\n")
        else:
            conn.recv(1024)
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
