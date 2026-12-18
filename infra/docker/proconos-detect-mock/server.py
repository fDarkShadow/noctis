#!/usr/bin/env python3
"""ProConOS (TCP 20547) mock.

PCOS_MODE:
  vuln     / answers the information request with a 106-byte ProConOS reply
  patched  / reads the request and closes without a reply
  echo     / echoes the request back (10 bytes, a reflector must not be reported)
  short    / answers a cc 01 reply that is too short (40 bytes)
"""
import os
import socket
import threading

MODE = os.environ.get("PCOS_MODE", "patched")
PORT = int(os.environ.get("PCOS_PORT", "20547"))

REQ = bytes.fromhex("cc01000b4002000047ee")


def field(s, n):
    return s.encode().ljust(n, b"\x00")


def reply():
    head = bytes([0xcc, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    return (head + field("ProConOS V4.1.0220 Jan 12 2015", 32) + field("NOCTIS-PLC LOGIC", 32)
            + field("NOCTISPRJ", 12) + field("NOCTISBOOT", 12) + field("Flash", 6))


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        if data != REQ:
            return
        if MODE == "vuln":
            c.sendall(reply())
        elif MODE == "echo":
            c.sendall(data)
        elif MODE == "short":
            c.sendall(reply()[:40])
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
