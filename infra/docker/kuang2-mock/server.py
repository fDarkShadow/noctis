#!/usr/bin/env python3
"""Kuang2 virus server mock (TCP 17300, raw, no HTTP).

KUANG2_MODE:
  vuln       sends the greeting "YOK2 ..." on connect
  patched    accepts the connection and sends nothing (another service)
  other      another service greeting with a different banner that merely mentions YOK2 later
"""
import os
import socket
import threading

MODE = os.environ.get("KUANG2_MODE", "patched")
PORT = int(os.environ.get("KUANG2_PORT", "17300"))


def handle(conn):
    try:
        if MODE == "vuln":
            conn.sendall(b"YOK2 Kuang2 server ready\r\n")
        elif MODE == "other":
            conn.sendall(b"220 hello, not YOK2 related\r\n")
        conn.settimeout(3)
        try:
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
