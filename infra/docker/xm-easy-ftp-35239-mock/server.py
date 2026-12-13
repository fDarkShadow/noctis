#!/usr/bin/env python3
"""XM Easy Personal FTP Server greeting mock (multiple buffer overflows in 5.7.0, BID 35239).

The mock only greets: it never models the overflow.

XMEASY35239_MODE:
  vuln     greets "220 Welcome to DXM's FTP Server 5.7.0"
  patched  greets "220 Welcome to DXM's FTP Server 5.8.0" (another release)
  other    another FTP server ("220 ProFTPD ready")
  silent   accepts the connection and sends nothing
"""
import os
import socket
import threading
import time

MODE = os.environ.get("XMEASY35239_MODE", "patched")
PORT = int(os.environ.get("XMEASY35239_PORT", "21"))
GREET = {
    "vuln": b"220 Welcome to DXM's FTP Server 5.7.0\r\n",
    "patched": b"220 Welcome to DXM's FTP Server 5.8.0\r\n",
    "other": b"220 ProFTPD ready\r\n",
}


def handle(conn):
    try:
        if MODE in GREET:
            conn.sendall(GREET[MODE])
        time.sleep(3)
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
