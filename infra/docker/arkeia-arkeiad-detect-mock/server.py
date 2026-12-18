#!/usr/bin/env python3
"""Arkeia arkeiad (TCP 617) mock.

ARK_MODE:
  vuln     / answers the connection request and the status frame with 00 60 00 04 framed replies
  patched  / accepts the connection and closes it without a reply
  other    / echoes every received byte back (generic echo service)
"""
import os
import socket
import threading

MODE = os.environ.get("ARK_MODE", "patched")
PORT = int(os.environ.get("ARK_PORT", "617"))


def frame(payload):
    return b"\x00\x60\x00\x04\x00\x00\x00" + bytes([len(payload)]) + payload


def handle(c):
    try:
        c.settimeout(5)
        first = c.recv(4096)
        if MODE == "vuln" and len(first) >= 123 and first[:2] == b"\x00\x41" and b"ARKADMIN" in first:
            c.sendall(frame(b"\x00" * 8))
            second = c.recv(4096)
            if second[:2] == b"\x00\x73":
                c.sendall(frame(b"4.3.0-1\x00"))
        elif MODE == "other":
            while first:
                c.sendall(first)
                first = c.recv(4096)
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
