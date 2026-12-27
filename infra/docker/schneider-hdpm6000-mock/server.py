#!/usr/bin/env python3
"""BACnet/IP (UDP 47808) mock of a PowerLogic HDPM6000: ReadProperty of model-name (70) and firmware-revision (44).

HDPM_MODE: vuln / patched answer with HDPM_VERSION; echo reflects every datagram.
"""
import os
import socket

MODE = os.environ.get("HDPM_MODE", "patched")
MODEL = os.environ.get("HDPM_MODEL", "HDPM6000")
VERSION = os.environ.get("HDPM_VERSION") or ("0.62.7" if MODE == "vuln" else "0.62.11")
PORT = int(os.environ.get("BAC_PORT", "47808"))


def reply(invoke, prop, text):
    value = b"\x00" + text.encode()
    apdu = bytes([0x30, invoke, 0x0C, 0x0C, 0x02, 0x00, 0x00, 0x05, 0x19, prop, 0x3E, 0x75, len(value)]) + value + b"\x3f"
    body = b"\x01\x00" + apdu
    return b"\x81\x0a" + (len(body) + 4).to_bytes(2, "big") + body


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "echo":
            s.sendto(data, addr)
        elif len(data) == 17 and data[:2] == b"\x81\x0a" and data[9] == 0x0C and data[15] == 0x19:
            text = {70: MODEL, 44: VERSION}.get(data[16])
            if text is not None:
                s.sendto(reply(data[8], data[16], text), addr)


if __name__ == "__main__":
    main()
