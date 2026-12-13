#!/usr/bin/env python3
"""httpdx FTP greeting mock (multiple buffer overflows in httpdx 0.5b, BID 35006).

The mock only greets: it never models the overflow.

HTTPDX35006_MODE:
  vuln        greets "220 httpdx 0.5 beta (Win32)"
  vuln_slash  greets "220 httpdx/0.5b (Win32)"
  patched     greets "220 httpdx/1.5 (Win32)" (a later release)
  other       another FTP server ("220 ProFTPD ready")
  silent      accepts the connection and sends nothing
"""
import os
import socket
import threading
import time

MODE = os.environ.get("HTTPDX35006_MODE", "patched")
PORT = int(os.environ.get("HTTPDX35006_PORT", "21"))
GREET = {
    "vuln": b"220 httpdx 0.5 beta (Win32)\r\n",
    "vuln_slash": b"220 httpdx/0.5b (Win32)\r\n",
    "patched": b"220 httpdx/1.5 (Win32)\r\n",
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
