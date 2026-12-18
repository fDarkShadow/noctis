#!/usr/bin/env python3
"""Minimal FAM (File Alteration Monitor) daemon mock on a TCP port.

FAMD_MODE:
  vuln     - answers the FAM connect request with a framed reply: 00 00 00 <len> "/..." 00
  patched  - no famd behind the port: reads the request, sends nothing
  echo     - echoes the request back (starts with 00 00 00 but the length byte and payload do not fit): must not be reported
"""
import os, socket, threading
MODE = os.environ.get("FAMD_MODE", "patched")
PORT = int(os.environ.get("FAMD_PORT", "1020"))


def handle(c):
    try:
        c.settimeout(5)
        req = b""
        while len(req) < 30:
            d = c.recv(30 - len(req))
            if not d:
                break
            req += d
        if MODE == "vuln" and req.startswith(b"\x00\x00\x00\x1aN"):
            body = b"/1\x00"
            c.sendall(b"\x00\x00\x00" + bytes([len(body)]) + body)
        elif MODE == "echo":
            c.sendall(req)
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
