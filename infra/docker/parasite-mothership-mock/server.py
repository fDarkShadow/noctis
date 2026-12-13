#!/usr/bin/env python3
"""4553 Parasite Mothership backdoor mock (raw TCP, port 21227 by default).

PARASITE_MODE:
  vuln       the string -0x45- is answered with a reply holding 0x53; other input gets nothing
  patched    accepts the connection, answers nothing
  reflector  honeypot: every input is answered with the 0x53 reply (the control must suppress the finding)
"""
import os
import socket
import threading

MODE = os.environ.get("PARASITE_MODE", "patched")
PORT = int(os.environ.get("PARASITE_PORT", "21227"))


def handle(conn):
    try:
        conn.settimeout(3)
        try:
            data = conn.recv(1024)
        except OSError:
            data = b""
        if MODE == "reflector" or (MODE == "vuln" and data.strip() == b"-0x45-"):
            conn.sendall(b"0x53 0x45 mothership ready\r\n")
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
