#!/usr/bin/env python3
"""Logitech Media Server CLI (TCP 9090) mock. Listens on LMS_PORT (default 9090).

LMS_MODE:
  vuln     answers "serverstatus" with a full status line (version 7.9.3)
  patched  accepts the connection and closes it without a reply
  partial  status line with server markers but no library totals
  echo     echoes the request line back (contains "serverstatus", no markers)
  other    answers with an unrelated greeting
"""
import os
import socket
import threading

MODE = os.environ.get("LMS_MODE", "patched")
PORT = int(os.environ.get("LMS_PORT", "9090"))
FULL = (b"serverstatus 0 50 lastscan%3A1700000000 version%3A7.9.3 uuid%3Aab12cd34 "
        b"info%20total%20albums%3A10 info%20total%20artists%3A4 info%20total%20genres%3A3 "
        b"info%20total%20songs%3A57 player%20count%3A0\r\n")
PARTIAL = b"serverstatus 0 50 lastscan%3A1700000000 version%3A7.9.3 uuid%3Aab12cd34 player%20count%3A0\r\n"


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        if MODE == "vuln" and data.startswith(b"serverstatus"):
            c.sendall(FULL)
        elif MODE == "partial" and data.startswith(b"serverstatus"):
            c.sendall(PARTIAL)
        elif MODE == "echo" and data:
            c.sendall(data)
        elif MODE == "other":
            c.sendall(b"220 hello\r\n")
    except OSError:
        pass
    finally:
        c.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
