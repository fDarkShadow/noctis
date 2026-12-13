#!/usr/bin/env python3
"""Sybase SQL Anywhere (ASA) UDP ping mock (UDP 2638).

ASA_MODE:
  vuln     a connectionless TDS ping datagram is answered with the server name and the TCP port
           (reply layout: 0x27 header bytes, name length at 0x27, name, 3 bytes, big-endian port)
  patched  no answer
  echo     answers every datagram (also random ones) with the same ping reply and a bogus
           name: control datagram must expose it
"""
import os
import socket
import struct

MODE = os.environ.get("ASA_MODE", "patched")
PORT = int(os.environ.get("ASA_PORT", "2638"))
NAME = b"noctis_demo"
PING_PREFIX = bytes([0x1B, 0x00, 0x00, 0x39, 0x00, 0x00, 0x00, 0x00, 0x12]) + b"CONNECTIONLESS_TDS"


def reply():
    head = bytes([0x1B, 0x00, 0x00]) + b"\x00" * 0x24  # 0x27 bytes
    return head + bytes([len(NAME) + 1]) + NAME + b"\x00\x00\x00" + struct.pack(">H", 2638)


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(4096)
        if MODE == "echo" or (MODE == "vuln" and data.startswith(PING_PREFIX)):
            s.sendto(reply(), addr)


if __name__ == "__main__":
    main()
