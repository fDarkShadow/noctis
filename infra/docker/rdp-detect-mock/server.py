#!/usr/bin/env python3
"""RDP service mock (TCP 3389, no CVE).

RDP_MODE
  vuln     answers the X.224 Connection Request with the 11-byte Connection Confirm 0300000b06d00000123400
  patched  closes the connection without a reply
  other    another service: replies with an HTTP error line
  silent   accepts the connection and sends nothing
RDP_PORT  listening port (default 3389)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("RDP_MODE", "patched")
PORT = int(os.environ.get("RDP_PORT", "3389"))


def handle(conn):
    try:
        conn.settimeout(10)
        data = conn.recv(4096)
        if MODE == "vuln" and data.startswith(b"\x03\x00"):
            conn.sendall(bytes.fromhex("0300000b06d00000123400"))
        elif MODE == "other":
            conn.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
        elif MODE == "silent":
            time.sleep(8)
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
