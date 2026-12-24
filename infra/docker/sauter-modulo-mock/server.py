#!/usr/bin/env python3
"""BACnet/IP (UDP 47808) mock of a controller's device object: vendor-name, model-name, firmware-revision.

BAC_VENDOR, BAC_MODEL, BAC_FIRMWARE set the three strings; BAC_MODE=echo echoes every datagram.
"""
import os
import socket

PROPS = {
    121: os.environ.get("BAC_VENDOR", "Fr. Sauter AG"),
    70: os.environ.get("BAC_MODEL", "modu680-AS"),
    44: os.environ.get("BAC_FIRMWARE", "3.2.0"),
}
MODE = os.environ.get("BAC_MODE", "")
PORT = int(os.environ.get("MODBUS_PORT", "47808"))


def reply(req):
    if len(req) != 17 or req[:2] != b"\x81\x0a" or req[9] != 0x0C or req[15] != 0x19 or req[16] not in PROPS:
        return None
    text = b"\0" + PROPS[req[16]].encode()
    tag = bytes([0x70 | len(text)]) if len(text) < 5 else bytes([0x75, len(text)])
    apdu = bytes([0x30, req[8], 0x0C, 0x0C]) + bytes.fromhex("02000001") + req[15:17] + b"\x3e" + tag + text + b"\x3f"
    body = b"\x01\x00" + apdu
    return b"\x81\x0a" + (len(body) + 4).to_bytes(2, "big") + body


s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", PORT))
while True:
    data, peer = s.recvfrom(1500)
    out = data if MODE == "echo" else reply(data)
    if out:
        s.sendto(out, peer)
