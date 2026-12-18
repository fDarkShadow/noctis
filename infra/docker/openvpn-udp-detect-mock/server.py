#!/usr/bin/env python3
"""OpenVPN UDP (1194) detection mock.

OVPN_MODE:
  vuln     / answers a 14-byte hard reset with opcode 8 (key id 0), server session id, ack of packet 0, client session id
  ack      / same with opcode 5 (P_ACK)
  nosid    / reply does not echo the client session id (FP guard)
  badop    / opcode 4 reply (not a reset/ack)
  patched  / answers nothing
  other    / echoes every datagram back
"""
import os
import socket

MODE = os.environ.get("OVPN_MODE", "patched")
PORT = int(os.environ.get("OVPN_PORT", "1194"))
SERVER_SID = bytes.fromhex("a1b2c3d4e5f60718")


def reply(req):
    op = {"vuln": 8, "ack": 5, "nosid": 8, "badop": 4}[MODE]
    sid = bytes(8) if MODE == "nosid" else req[1:9]
    return bytes([op << 3]) + SERVER_SID + b"\x01\x00\x00\x00\x00" + sid + b"\x00\x00\x00\x00"


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "other":
            s.sendto(data, addr)
        elif MODE != "patched" and len(data) == 14 and data[0] == 0x38:
            s.sendto(reply(data), addr)


if __name__ == "__main__":
    main()
