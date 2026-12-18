#!/usr/bin/env python3
"""FSP (File Service Protocol) UDP mock.

FSP_MODE:
  vuln     / answers the version request (command 0x10) with a version reply carrying the server banner
  patched  / answers nothing
  other    / answers every datagram with "NO" (a different UDP service)
"""
import os
import socket
import struct

MODE = os.environ.get("FSP_MODE", "patched")
PORT = int(os.environ.get("FSP_PORT", "2221"))
BANNER = b"fspd 2.8.1b29\n\x00"


def version_reply(req):
    # cmd, checksum, key, sequence, data length, position (12-byte FSP header) + banner
    return struct.pack(">BBHHHI", 0x10, 0, *struct.unpack(">HH", req[2:6]), len(BANNER), 0) + BANNER


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "vuln" and len(data) == 12 and data[0] == 0x10:
            s.sendto(version_reply(data), addr)
        elif MODE == "other":
            s.sendto(b"NO", addr)


if __name__ == "__main__":
    main()
