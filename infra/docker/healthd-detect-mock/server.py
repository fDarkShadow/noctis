#!/usr/bin/env python3
"""FreeBSD Health Daemon (HealthD) mock (TCP 1281, no CVE).

HEALTHD_MODE
  vuln     answers "VER d" with a version string, every other command with "ERROR: Unsupported command"
  patched  closes the connection without a reply
  other    another service: answers every request with an HTTP error
  silent   accepts the connection and sends nothing
HEALTHD_PORT  listening port (default 1281)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("HEALTHD_MODE", "patched")
PORT = int(os.environ.get("HEALTHD_PORT", "1281"))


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
            elif data.startswith(b"VER d"):
                conn.sendall(b"healthd 0.7.1\n")
            else:
                conn.sendall(b"ERROR: Unsupported command\n")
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
