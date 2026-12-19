#!/usr/bin/env python3
"""Danware NetOp TCP mock (TCP 6502, no CVE).

NETOP_MODE
  vuln     full banner: d6 81 81 .. f8 .. "Corsair" .., 32 bytes, module flags = Remote Control Host (0x02)
  guest    same banner with the Guest flag (0x04)
  short    short answer: 27 bytes, byte 5 and byte 7 = f9
  patched  closes the connection without reply
  other    another service: answers with an SMTP-style 220 line
  badhdr   32 bytes starting d6 but byte 2 != byte 1 (header check)
  silent   accepts the connection and sends nothing
NETOP_PORT  listening port (default 6502)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("NETOP_MODE", "patched")
PORT = int(os.environ.get("NETOP_PORT", "6502"))


def banner(flags, b2=0x81):
    b = bytearray(32)
    b[0:3] = bytes([0xD6, 0x81, b2])
    b[3] = 0x06
    b[7] = 0xF8
    b[11:18] = b"Corsair"
    b[31] = flags
    return bytes(b)


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE == "silent":
            time.sleep(8)
            return
        if MODE == "patched":
            return
        conn.recv(4096)
        if MODE == "vuln":
            conn.sendall(banner(0x02))
        elif MODE == "guest":
            conn.sendall(banner(0x04))
        elif MODE == "short":
            conn.sendall(bytes([0xD6, 0x81, 0x81, 0x00, 0x00, 0xF9, 0x00, 0xF9]) + bytes(19))
        elif MODE == "badhdr":
            conn.sendall(banner(0x02, b2=0x82))
        elif MODE == "other":
            conn.sendall(b"220 mail.example.org ESMTP ready\r\n")
        conn.recv(4096)
    except OSError:
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
