#!/usr/bin/env python3
"""RemoteNC backdoor listener mock (TCP 19340).

The listener greets each client with a password prompt and then waits for input.

REMOTENC_MODE:
  vuln     greets with "RemoteNC Control Password:"
  patched  a different service on the port: greets with "Welcome" and no RemoteNC prompt
  silent   accepts the connection and sends nothing
"""
import os
import socket
import threading
import time

MODE = os.environ.get("REMOTENC_MODE", "patched")
PORT = int(os.environ.get("REMOTENC_PORT", "19340"))


def handle(conn):
    try:
        if MODE == "vuln":
            conn.sendall(b"RemoteNC Control Password:\r\n")
        elif MODE == "patched":
            conn.sendall(b"Welcome\r\n")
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
