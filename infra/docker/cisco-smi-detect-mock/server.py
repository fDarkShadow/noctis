#!/usr/bin/env python3
"""Cisco Smart Install (SMI) detection mock (no CVE).

TCP 4786. SMI_MODE:
  vuln     answers the 17-byte hello with the 20-byte SMI reply
  patched  closes the connection without a reply
  echo     answers anything with the request bytes (must not match)
  partial  answers with a 20-byte frame of other content (must not match)
"""
import os
import socket
import threading

MODE = os.environ.get("SMI_MODE", "patched")
PORT = int(os.environ.get("SMI_PORT", "4786"))
HELLO = bytes.fromhex("0000000100000001000000030000000100")
REPLY = bytes.fromhex("0000000400000000000000040000000400000001")


def handle(conn):
    try:
        conn.settimeout(5)
        data = conn.recv(64)
        if MODE == "vuln" and data == HELLO:
            conn.sendall(REPLY)
        elif MODE == "echo" and data:
            conn.sendall(data)
        elif MODE == "partial" and data:
            conn.sendall(bytes(20))
    except Exception:
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
