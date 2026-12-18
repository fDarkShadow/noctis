#!/usr/bin/env python3
"""Minimal BGP speaker mock on TCP 179.

BGP_MODE:
  vuln     - answers a BGP OPEN with its own OPEN message (marker, length 29, type 1)
  patched  - BGP not reachable: reads the message, sends nothing
  echo     - answers anything with a text reply that lacks the BGP marker (must not be reported)
"""
import os, socket, threading
MODE = os.environ.get("BGP_MODE", "patched")
PORT = int(os.environ.get("BGP_PORT", "179"))
OPEN = b"\xff" * 16 + b"\x00\x1d\x01\x04\xfd\xe8\x00\xb4\xc0\x00\x02\x01\x00"


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(4096)
        if MODE == "vuln" and data.startswith(b"\xff" * 16) and len(data) > 18 and data[18] == 1:
            c.sendall(OPEN)
        elif MODE == "echo" and data:
            c.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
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
