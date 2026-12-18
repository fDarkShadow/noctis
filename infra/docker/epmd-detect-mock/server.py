#!/usr/bin/env python3
"""epmd (TCP 4369) mock.

EPMD_MODE:
  vuln     / answers the NAMES request (00 01 6e) with port 4369 and a node list, then closes
  patched  / accepts the connection and closes it without a reply
  other    / answers with an unrelated text greeting
"""
import os
import socket
import threading

MODE = os.environ.get("EPMD_MODE", "patched")
PORT = int(os.environ.get("EPMD_PORT", "4369"))


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(64)
        if MODE == "vuln" and data == b"\x00\x01n":
            c.sendall(b"\x00\x00\x11\x11name rabbit at port 25672\n")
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
