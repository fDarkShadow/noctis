#!/usr/bin/env python3
"""NETASQ IPS-Firewall administration service mock (TCP 1300, no CVE).

NETASQ_MODE
  vuln     answers VT-TEST with a 200 status line and QUIT with a 103 status line
  patched  closes the connection without a reply
  other    another service: answers every request with an HTTP error
  half     answers VT-TEST like the real service but never the QUIT status line (no finding)
  silent   accepts the connection and sends nothing
NETASQ_PORT  listening port (default 1300)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("NETASQ_MODE", "patched")
PORT = int(os.environ.get("NETASQ_PORT", "1300"))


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
            elif data.startswith(b"VT-TEST"):
                conn.sendall(b'200 code=00a01000 msg="Ok"\r\n')
            elif data.startswith(b"QUIT") and MODE != "half":
                conn.sendall(b'103 code=00a00100 msg="Bye..."\r\n')
                return
            else:
                conn.sendall(b'500 code=01000000 msg="Unknown command"\r\n')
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
