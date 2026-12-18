#!/usr/bin/env python3
"""Aerospike info service (TCP 3000) mock.

AERO_MODE:
  vuln     / answers an info "version" request with the info header and an Aerospike version string
  patched  / accepts the connection and closes it without a reply
  other    / answers with an unrelated text greeting
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("AERO_MODE", "patched")
PORT = int(os.environ.get("AERO_PORT", "3000"))
VERSION = b"Aerospike Community Edition build 6.4.0.3\n"


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(1024)
        if MODE == "vuln" and len(data) >= 8 and data[:2] == b"\x02\x01" and data[8:] == b"version\n":
            c.sendall(b"\x02\x01" + struct.pack(">Q", len(VERSION))[2:] + VERSION)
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
