#!/usr/bin/env python3
"""Danware NetOp UDP mock (UDP 6502, no CVE).

NETOP_MODE
  vuln     full banner: d6 81 81 .. f8 .. "Corsair" .., 32 bytes, module flags = Remote Control Host (0x02)
  school   same banner with the School Student flag (0x08)
  short    short answer: 27 bytes, byte 5 and byte 7 = f9
  patched  answers nothing
  other    another UDP service: answers every datagram with "NO"
  badhdr   32 bytes starting d6 but byte 2 != byte 1 (header check)
NETOP_PORT  listening port (default 6502)
"""
import os
import socket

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


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "vuln":
            s.sendto(banner(0x02), addr)
        elif MODE == "school":
            s.sendto(banner(0x08), addr)
        elif MODE == "short":
            s.sendto(bytes([0xD6, 0x81, 0x81, 0x00, 0x00, 0xF9, 0x00, 0xF9]) + bytes(19), addr)
        elif MODE == "badhdr":
            s.sendto(banner(0x02, b2=0x82), addr)
        elif MODE == "other":
            s.sendto(b"NO", addr)


if __name__ == "__main__":
    main()
