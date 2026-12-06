#!/usr/bin/env python3
"""Minimal UDP NTP mock answering mode-6 readvar with an NTPsec version string.

NTPSEC_VERSION is the string reported in the `version` system variable
(vuln: ntpsec-0.9.6, patched: ntpsec-0.9.7).
"""
import os
import socket

VERSION = os.environ.get("NTPSEC_VERSION", "ntpsec-0.9.7")
PORT = int(os.environ.get("NTP_PORT", "123"))


def build_reply(req: bytes) -> bytes:
    data = ('version="%s", processor="x86_64", system="Linux/5.10", leap=0, '
            'stratum=2, precision=-23' % VERSION).encode()
    # li_vn_mode (VN echoed, mode 6), response bit + opcode, seq, status, assoc 0, offset 0, count
    head = bytes([req[0] & 0x3F | 0x00, 0x80 | (req[1] & 0x1F)]) + req[2:4]
    head += b"\x00\x00\x00\x00\x00\x00" + len(data).to_bytes(2, "big")
    pad = (-len(data)) % 4
    return head + data + b"\x00" * pad


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if len(data) >= 12 and data[0] & 0x07 == 6 and data[1] & 0x1F == 2:
            s.sendto(build_reply(data), addr)


if __name__ == "__main__":
    main()
