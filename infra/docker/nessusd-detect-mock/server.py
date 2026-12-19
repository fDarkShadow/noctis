#!/usr/bin/env python3
"""Nessus daemon mock (TCP 1241, no CVE).

NESSUSD_MODE
  vuln     repeats a "< NTP/1.0 >" or "< NTP/1.2 >" greeting line, ignores every other line
  patched  closes the connection without a reply
  echo     echoes every line (an echo service must not be reported)
  other    another service: answers every request with an HTTP error
  silent   accepts the connection and sends nothing
NESSUSD_PORT  listening port (default 1241)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("NESSUSD_MODE", "patched")
PORT = int(os.environ.get("NESSUSD_PORT", "1241"))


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
            line = data.strip()
            if MODE == "echo":
                conn.sendall(data)
            elif MODE == "other":
                conn.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
            elif line in (b"< NTP/1.0 >", b"< NTP/1.2 >"):
                conn.sendall(line + b"\n")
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
