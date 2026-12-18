#!/usr/bin/env python3
"""BACnet/IP (UDP 47808) mock.

BAC_MODE:
  vuln     / answers the ReadProperty request with a BACnet/IP complex-ack (device object identifier)
  patched  / answers nothing
  other    / echoes every datagram back (a reflecting UDP service)
"""
import os
import socket

MODE = os.environ.get("BAC_MODE", "patched")
PORT = int(os.environ.get("BAC_PORT", "47808"))
REPLY = bytes.fromhex("810a0017010030010c0c02000005194b3ec4020000053f")


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "vuln" and data[:2] == b"\x81\x0a" and len(data) == 17:
            s.sendto(REPLY, addr)
        elif MODE == "other":
            s.sendto(data, addr)


if __name__ == "__main__":
    main()
