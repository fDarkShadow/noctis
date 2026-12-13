#!/usr/bin/env python3
"""URCS mock (raw TCP, port 3360 by default).

URCS_MODE:
  vuln       the string iux is answered with a run of dollar signs; other input gets nothing
  patched    accepts the connection, answers nothing
  reflector  honeypot: every input is answered with the dollar-sign reply (the control must suppress the finding)
"""
import os
import socket
import threading

MODE = os.environ.get("URCS_MODE", "patched")
PORT = int(os.environ.get("URCS_PORT", "3360"))


def handle(conn):
    try:
        conn.settimeout(3)
        try:
            data = conn.recv(1024)
        except OSError:
            data = b""
        if MODE == "reflector" or (MODE == "vuln" and data.strip() == b"iux"):
            conn.sendall(b"$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$\r\n")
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
