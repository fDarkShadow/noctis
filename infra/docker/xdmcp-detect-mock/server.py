#!/usr/bin/env python3
"""XDMCP display manager mock (UDP 177).

XDMCP_MODE:
  vuln     answers a QUERY with WILLING (opcode 4)
  unwilling answers a QUERY with UNWILLING (opcode 5)
  patched  no reply
  echo     reflector: sends the request back unchanged (opcode 2, must not be reported)
  other    reply with version 1 but opcode 1 (not WILLING/UNWILLING)
"""
import os
import socket

MODE = os.environ.get("XDMCP_MODE", "patched")
PORT = int(os.environ.get("XDMCP_PORT", "177"))
QUERY = bytes.fromhex("0001000200010000")


def arr8(b):
    return len(b).to_bytes(2, "big") + b


def reply(op):
    body = arr8(b"") + arr8(b"noctis-host") + arr8(b"Willing to manage")
    return b"\x00\x01" + op.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "echo":
            s.sendto(data, addr)
        elif data == QUERY:
            op = {"vuln": 4, "unwilling": 5, "other": 1}.get(MODE)
            if op:
                s.sendto(reply(op), addr)


if __name__ == "__main__":
    main()
