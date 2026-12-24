#!/usr/bin/env python3
"""RTPS participant mock on UDP 7400. CYCLONEDDS_MODE: vuln (0.10.4), patched (0.10.5), other
(another DDS vendor id announcing the same text)."""
import os
import socket
import struct

MODE = os.environ.get("CYCLONEDDS_MODE", "patched")
VERSION = {"vuln": "0.10.4", "patched": "0.10.5", "other": "0.10.4"}[MODE]
VENDOR = b"\x01\x0f" if MODE == "other" else b"\x01\x10"


def pid(number, value):
    value += b"\x00" * (-len(value) % 4)
    return struct.pack("<HH", number, len(value)) + value


def announcement():
    prefix = VENDOR + os.urandom(10)
    text = f"mockhost/{VERSION}/Linux/Linux".encode() + b"\x00"
    info = struct.pack("<IIIII", 0, 0x2c, 0, 0, 0) + struct.pack("<I", len(text)) + text
    payload = (b"\x00\x03\x00\x00" + pid(0x15, b"\x02\x01") + pid(0x16, VENDOR)
               + pid(0x50, prefix + b"\x00\x00\x01\xc1") + pid(0x8007, info) + pid(1, b""))
    data = (struct.pack("<HH", 0, 16) + b"\x00\x01\x00\xc7" + b"\x00\x01\x00\xc2"
            + struct.pack("<iI", 0, 1) + payload)
    return b"RTPS\x02\x01" + VENDOR + prefix + b"\x15\x05" + struct.pack("<H", len(data)) + data


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 7400))
    while True:
        packet, peer = sock.recvfrom(65535)
        if packet[:4] == b"RTPS":
            sock.sendto(announcement(), peer)


if __name__ == "__main__":
    main()
