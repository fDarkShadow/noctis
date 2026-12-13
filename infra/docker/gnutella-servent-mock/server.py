#!/usr/bin/env python3
"""Gnutella 0.4 servent mock (raw TCP, port 6346). GNU_MODE: vuln (shares passwd / win.ini: QueryHit for those words only) |
patched (shares nothing: never answers a Query) | echo (answers every Query with a hit -> the random-word control
suppresses it) | nognu (answers the handshake with something else). GNU_PORT: listen port, default 6346."""
import os
import socket
import struct
import threading

MODE = os.environ.get("GNU_MODE", "patched")
PORT = int(os.environ.get("GNU_PORT", "6346"))


def read_exact(c, n):
    buf = b""
    while len(buf) < n:
        d = c.recv(n - len(buf))
        if not d:
            return b""
        buf += d
    return buf


def hit(msgid, name):
    res = struct.pack("<I", 1) + struct.pack("<I", 1234) + name.encode() + b"\x00\x00"
    payload = bytes([1]) + struct.pack("<H", PORT) + bytes([10, 0, 0, 1]) + struct.pack("<I", 100) + res + b"\x11" * 16
    return msgid + bytes([0x81, 1, 0]) + struct.pack("<I", len(payload)) + payload


def handle(c):
    try:
        c.settimeout(10)
        got = b""
        while b"\n\n" not in got:
            d = c.recv(64)
            if not d:
                return
            got += d
        if not got.startswith(b"GNUTELLA CONNECT/0.4"):
            return
        if MODE == "nognu":
            c.sendall(b"GNUTELLA/0.4 503 busy\n\n")
            return
        c.sendall(b"GNUTELLA OK\n\n")
        while True:
            head = read_exact(c, 23)
            if len(head) < 23:
                return
            ln = struct.unpack("<I", head[19:23])[0]
            body = read_exact(c, ln) if ln else b""
            if head[16] != 0x80:
                continue
            word = body[2:].split(b"\x00")[0].decode("latin-1")
            if MODE == "echo" or (MODE == "vuln" and word in ("passwd", "win.ini")):
                c.sendall(hit(head[:16], "/etc/" + word))
    except Exception:
        pass
    finally:
        c.close()


def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
