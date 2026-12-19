#!/usr/bin/env python3
"""Ubiquiti discovery protocol mock (UDP 10001).

UBNT_MODE:
  vuln     answers the query with a TLV record (MAC + firmware + hostname)
  patched  no reply
  echo     reflector: sends the 4-byte query back (empty body, must not be reported)
  short    header only claims 20 bytes of body but sends 3 (length mismatch)
"""
import os
import socket

MODE = os.environ.get("UBNT_MODE", "patched")
PORT = int(os.environ.get("UBNT_PORT", "10001"))
QUERY = bytes.fromhex("01000000")


def tlv(t, v):
    return bytes([t]) + len(v).to_bytes(2, "big") + v


def record():
    body = tlv(1, bytes.fromhex("0418d6aabbcc")) + tlv(3, b"XW.ar934x.v6.3.0") + tlv(0x0B, b"noctis-ap")
    return bytes([1, 0, 0, len(body)]) + body


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "echo":
            s.sendto(data, addr)
        elif data == QUERY:
            if MODE == "vuln":
                s.sendto(record(), addr)
            elif MODE == "short":
                s.sendto(bytes([1, 0, 0, 20]) + b"abc", addr)


if __name__ == "__main__":
    main()
