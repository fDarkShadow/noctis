#!/usr/bin/env python3
"""PROFINET IO endpoint mapper (34964/udp) mock.

Answers a connectionless DCE/RPC ept_lookup request with one entry whose annotation is
"DeviceType[25] OrderID[20] HW SW", as a PROFINET IO device does.

PNIO_MODE:
  vuln     a SIRIUS 3SK2 PROFINET interface module (order number PNIO_ORDER, default 3SK2511-2FA10)
  other    another PROFINET device (a SIMATIC S7-1500 order number)
  patched  no reply
  echo     reflector: sends the request back unchanged
"""
import os
import socket
import struct

MODE = os.environ.get("PNIO_MODE", "patched")
PORT = int(os.environ.get("PNIO_PORT", "34964"))
EPM_UUID = bytes.fromhex("0883afe11f5dc91191a408002b14a0fa")


def reply(request):
    name, order = "SIRIUS", os.environ.get("PNIO_ORDER", "3SK2511-2FA10")
    if MODE == "other":
        name, order = "S7-1500", "6ES7 515-2AM01-0AB0"
    annotation = ("%-25s %-20s %5u %c%3u%3u%3u" % (name, order, 1, "V", 1, 0, 0)).encode() + b"\0"
    # entry handle, num_ents, array (max, offset, actual), entry: object uuid, tower pointer, annotation
    body = bytes(20) + struct.pack("<IIII", 1, 1, 0, 1) + bytes(16)
    body += struct.pack("<III", 1, 0, len(annotation)) + annotation + struct.pack("<I", 0)
    header = bytearray(request[:80])
    header[1] = 2  # response
    header[74:76] = struct.pack("<H", len(body))
    return bytes(header) + body


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "echo":
            s.sendto(data, addr)
        elif MODE in ("vuln", "other"):
            # version 4 request, ept_lookup (opnum 2) on the endpoint mapper interface
            if len(data) >= 156 and data[0:2] == b"\x04\x00" and data[24:40] == EPM_UUID and data[68:70] == b"\x02\x00":
                s.sendto(reply(data), addr)


if __name__ == "__main__":
    main()
