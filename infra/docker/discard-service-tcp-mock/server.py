#!/usr/bin/env python3
"""Discard service (TCP, RFC 863) mock.

DISCARD_MODE:
  vuln     / reads and silently drops everything, keeps the connection open
  patched  / answers every line with a banner (not a discard service)
  closed   / closes the connection as soon as it is accepted
"""
import os
import socket
import threading

MODE = os.environ.get("DISCARD_MODE", "patched")
PORT = int(os.environ.get("DISCARD_PORT", "9"))


def handle(c):
    try:
        c.settimeout(20)
        if MODE == "closed":
            return
        while True:
            data = c.recv(4096)
            if not data:
                break
            if MODE == "patched":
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
