#!/usr/bin/env python3
"""Delta UPS daemon mock (raw TCP, default port 2710).

DUPS_MODE
  vuln     answers a newline with the product name and protocol strings
  greeting sends the strings on connect without waiting for input
  patched  a service that closes the connection without a reply
  weak     answers with a single protocol string ("ATZ" only): must not be reported
"""
import os
import socket
import threading

MODE = os.environ.get("DUPS_MODE", "patched")
PORT = int(os.environ.get("DUPS_PORT", "2710"))
TEXT = b"DeltaUPS Network Management Daemon\r\nNET01 STS00\r\nATZ\r\nATDT\r\n"


def handle(conn):
    try:
        conn.settimeout(3)
        if MODE == "greeting":
            conn.sendall(TEXT)
            return
        if MODE == "patched":
            return
        try:
            conn.recv(64)
        except socket.timeout:
            pass
        conn.sendall(TEXT if MODE == "vuln" else b"ATZ\r\n")
    except OSError:
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
