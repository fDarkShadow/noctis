#!/usr/bin/env python3
"""Citrix ICA server (TCP 1494) mock.

CITRIX_MODE:
  vuln     / sends the ICA greeting "\\x7fICA\\x00..." as soon as a client connects
  patched  / accepts the connection and sends nothing
  other    / sends an unrelated text greeting
"""
import os
import socket
import threading
import time

MODE = os.environ.get("CITRIX_MODE", "patched")
PORT = int(os.environ.get("CITRIX_PORT", "1494"))


def handle(c):
    try:
        c.settimeout(5)
        if MODE == "vuln":
            c.sendall(b"\x7f\x7fICA\x00\x00\x00\x00")
        elif MODE == "other":
            c.sendall(b"220 hello\r\n")
        time.sleep(1)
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
