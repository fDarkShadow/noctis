#!/usr/bin/env python3
"""NDMP (TCP 10000) mock.

NDMP_MODE:
  vuln     / sends the NDMP_NOTIFY_CONNECTED greeting on connect
  patched  / accepts the connection and sends nothing
  echo     / echoes what the client sends, sends nothing first
  other    / sends an unrelated binary greeting (first word not 1)
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("NDMP_MODE", "patched")
PORT = int(os.environ.get("NDMP_PORT", "10000"))


def frame(seq):
    # sequence number, timestamp, type 0 (request), code 0x502 (NOTIFY_CONNECTED), reply seq 0, error 0, then version 4 + text
    body = struct.pack(">IIIIII", seq, 1700000000, 0, 0x502, 0, 0) + struct.pack(">II", 4, 0)
    return struct.pack(">I", 0x80000000 | len(body)) + body


def handle(c):
    try:
        c.settimeout(5)
        if MODE == "vuln":
            c.sendall(frame(1))
        elif MODE == "other":
            c.sendall(frame(0))
        elif MODE == "echo":
            d = c.recv(512)
            if d:
                c.sendall(d)
        else:
            c.recv(512)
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
