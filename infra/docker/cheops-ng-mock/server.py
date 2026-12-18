#!/usr/bin/env python3
"""Minimal Cheops NG agent mock on TCP 2300.

CHEOPS_MODE:
  vuln     - password-protected agent: answers the 20-byte hello with the 8-byte header 00 00 00 10 00 0c 00 6c
  open     - unprotected agent: ignores the hello, answers the 32-byte probe with a frame that holds 01 00 00 7f
  patched  - agent not reachable: reads, sends nothing
  echo     - answers anything with a text reply (must not be reported)
"""
import os, socket, threading
MODE = os.environ.get("CHEOPS_MODE", "patched")
PORT = int(os.environ.get("CHEOPS_PORT", "2300"))
PW = bytes.fromhex("00000010000c006c") + b"\x00" * 8
OPEN = bytes.fromhex("00000018000c0002") + bytes.fromhex("0100007f0100007f") + b"\x00" * 8


def handle(c):
    try:
        c.settimeout(8)
        hello = c.recv(512)
        if MODE == "vuln" and hello.startswith(bytes.fromhex("00000014000c0004")):
            c.sendall(PW)
        elif MODE == "open" and hello.startswith(bytes.fromhex("00000014000c0004")):
            probe = c.recv(512)
            if probe.startswith(bytes.fromhex("00000020000c0002")):
                c.sendall(OPEN)
        elif MODE == "echo" and hello:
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
