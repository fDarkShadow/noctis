#!/usr/bin/env python3
"""Logitech Media Server / SqueezeCenter discovery (UDP 3483) mock.

LMS_UDP_MODE:
  vuln     / answers the discovery request with ENAME..JSON..VERS..UUID.. (version 8.3.1)
  patched  / answers nothing
  other    / answers every datagram with "NO"
  partial  / ENAME + JSON only (no VERS/UUID)
"""
import os
import socket

MODE = os.environ.get("LMS_UDP_MODE", "patched")
PORT = int(os.environ.get("LMS_UDP_PORT", "3483"))


def tlv(tag, val):
    return tag + bytes([len(val)]) + val


FULL = (tlv(b"ENAME", b"Living Room") + tlv(b"JSON", b"9000") + tlv(b"VERS", b"8.3.1")
        + tlv(b"UUID", b"0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9"))
PARTIAL = tlv(b"ENAME", b"Living Room") + tlv(b"JSON", b"9000")


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "vuln" and data.startswith(b"eIPAD"):
            s.sendto(FULL, addr)
        elif MODE == "partial" and data.startswith(b"eIPAD"):
            s.sendto(PARTIAL, addr)
        elif MODE == "other":
            s.sendto(b"NO", addr)


if __name__ == "__main__":
    main()
