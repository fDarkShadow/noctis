#!/usr/bin/env python3
"""Omron FINS (UDP 9600) mock.

FINS_MODE:
  vuln     / answers the FINS controller data read command (0501) with a 49-byte controller data reply
  patched  / answers nothing
  other    / answers every datagram with "NO" (a different UDP service)
  short    / FINS response header but only 20 bytes (below the 49-byte minimum)
  badhdr   / 49+ bytes but the first byte is 0x00 (not a FINS response)
"""
import os
import socket

MODE = os.environ.get("FINS_MODE", "patched")
PORT = int(os.environ.get("FINS_PORT", "9600"))

HEADER = bytes.fromhex("c0000200630000" "00" "00ef0501") + b"\x00\x00"  # 14 bytes


def reply(first=0xC0):
    model = b"CJ2M-CPU31".ljust(30, b"\x00")
    version = b"2.0\x00\x00"
    return bytes([first]) + HEADER[1:] + model + version  # 14 + 30 + 5 = 49


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "vuln" and b"\x05\x01" in data:
            s.sendto(reply(), addr)
        elif MODE == "short" and b"\x05\x01" in data:
            s.sendto(reply()[:20], addr)
        elif MODE == "badhdr" and b"\x05\x01" in data:
            s.sendto(reply(0x00), addr)
        elif MODE == "other":
            s.sendto(b"NO", addr)


if __name__ == "__main__":
    main()
