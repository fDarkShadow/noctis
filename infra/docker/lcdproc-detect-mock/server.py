#!/usr/bin/env python3
"""LCDproc server (LCDd) mock (TCP 13666, no CVE).

LCDPROC_MODE
  vuln     answers "hello" with the LCDproc greeting, anything else with "huh? Unknown command"
  patched  closes the connection without a reply
  other    another service: answers every request with an HTTP error
  silent   accepts the connection and sends nothing
LCDPROC_PORT  listening port (default 13666)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("LCDPROC_MODE", "patched")
PORT = int(os.environ.get("LCDPROC_PORT", "13666"))


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE == "patched":
            return
        if MODE == "silent":
            time.sleep(8)
            return
        while True:
            data = conn.recv(4096)
            if not data:
                return
            if MODE == "other":
                conn.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
            elif data.startswith(b"hello"):
                conn.sendall(b"connect LCDproc 0.5.9 protocol 0.3 lcd wid 20 hgt 4 cellwid 5 cellhgt 8\n")
            else:
                conn.sendall(b"huh? Unknown command\n")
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
