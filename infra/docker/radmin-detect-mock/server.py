#!/usr/bin/env python3
"""Radmin server (TCP 4899) mock.

RADMIN_MODE:
  vuln     answers the handshake with 01 00 00 00 25 01
  patched  accepts the connection and sends nothing
  echo     echoes the handshake back
  other    answers with an unrelated six-byte header
"""
import os
import socket
import threading

MODE = os.environ.get("RADMIN_MODE", "patched")
PORT = int(os.environ.get("RADMIN_PORT", "4899"))


def handle(c):
    try:
        c.settimeout(5)
        d = c.recv(512)
        if not d:
            return
        if MODE == "vuln":
            c.sendall(bytes.fromhex("010000002501"))
        elif MODE == "other":
            c.sendall(bytes.fromhex("010000002600"))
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
