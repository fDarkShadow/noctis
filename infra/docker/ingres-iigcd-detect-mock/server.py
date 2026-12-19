#!/usr/bin/env python3
"""Ingres Communications Server (iigcd, TCP 21071) mock.

INGRES_MODE:
  vuln     / answers the connection-initiation frame with a DMML reply (first LE word = reply length)
  patched  / accepts the connection and sends nothing
  echo     / echoes the request back (must not be reported)
  badlen   / DMML reply whose length word is wrong
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("INGRES_MODE", "patched")
PORT = int(os.environ.get("INGRES_PORT", "21071"))


def reply(wrong=False):
    body = b"\x00\x00" + b"\x01\x02\x00\x00" + b"DMML" + b"\x03\x0d\x01\x01"
    n = 2 + len(body)
    return struct.pack("<H", n + 7 if wrong else n) + body


def handle(c):
    try:
        c.settimeout(5)
        d = c.recv(512)
        if not d:
            return
        if MODE == "vuln":
            c.sendall(reply())
        elif MODE == "badlen":
            c.sendall(reply(True))
        elif MODE == "echo":
            c.sendall(d)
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
