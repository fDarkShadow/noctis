#!/usr/bin/env python3
"""SOCKS proxy mock (TCP 1080, no CVE).

SOCKS_MODE
  vuln     SOCKS4 + SOCKS5 server: BIND request -> granted reply; method negotiation -> "no authentication"
  auth     SOCKS5 only, prefers username/password (method 02)
  socks4   SOCKS4 only (a SOCKS5 greeting gets the connection closed)
  patched  closes the connection without reply
  other    another service: answers every request with an SMTP-style "220" line
  silent   accepts the connection and sends nothing
SOCKS_PORT  listening port (default 1080)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("SOCKS_MODE", "patched")
PORT = int(os.environ.get("SOCKS_PORT", "1080"))


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE == "silent":
            time.sleep(8)
            return
        if MODE == "patched":
            return
        data = conn.recv(4096)
        if MODE == "other":
            conn.sendall(b"220 mail.example.org ESMTP ready\r\n")
        elif data[:1] == b"\x04" and MODE in ("vuln", "socks4"):
            # status 90 (granted), port 1080, address 192.0.2.7
            conn.sendall(bytes([0, 90, 0x04, 0x38, 192, 0, 2, 7]))
        elif data[:1] == b"\x05" and MODE in ("vuln", "auth"):
            method = 2 if MODE == "auth" else 0
            conn.sendall(bytes([5, method]))
            if method == 0:
                conn.recv(4096)
                # succeeded, IPv4 bound address 192.0.2.7:1080
                conn.sendall(bytes([5, 0, 0, 1, 192, 0, 2, 7, 0x04, 0x38]))
                conn.recv(4096)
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
