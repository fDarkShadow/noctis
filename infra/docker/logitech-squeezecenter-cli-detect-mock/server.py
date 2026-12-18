#!/usr/bin/env python3
"""Logitech Media Server (SqueezeCenter) CLI (TCP 9090) mock.

SQCLI_MODE:
  vuln     / answers "serverstatus" with a full server status line
  patched  / accepts the connection and closes it without a reply
  echo     / echoes the command back (a reflector must not be reported)
  partial  / answers "serverstatus" with status keys but no library totals
"""
import os
import socket
import threading

MODE = os.environ.get("SQCLI_MODE", "patched")
PORT = int(os.environ.get("SQCLI_PORT", "9090"))

FULL = (b"serverstatus 0 50 lastscan%3A1700000000 version%3A7.9.2 uuid%3Aabcdef0123456789 "
        b"info%20total%20albums%3A120 info%20total%20artists%3A45 info%20total%20genres%3A12 "
        b"info%20total%20songs%3A1500 player%20count%3A0 sn%20player%20count%3A0 other%20player%20count%3A0\n")
PARTIAL = b"serverstatus 0 50 version%3A7.9.2 player%20count%3A0\n"


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(256)
        if not data.startswith(b"serverstatus"):
            return
        if MODE == "vuln":
            c.sendall(FULL)
        elif MODE == "echo":
            c.sendall(data)
        elif MODE == "partial":
            c.sendall(PARTIAL)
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
