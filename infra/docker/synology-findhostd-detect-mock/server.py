#!/usr/bin/env python3
"""Synology findhostd (UDP 9999) mock.

FINDHOSTD_MODE:
  vuln     / answers a discovery request (magic 12345678 "SYNO") with a findhost reply
  patched  / never replies
  echo     / sends back the datagram it receives (a reflector must not be reported)
  other    / answers with a fixed text that is not a findhost reply
"""
import os
import socket

MODE = os.environ.get("FINDHOSTD_MODE", "patched")
PORT = int(os.environ.get("FINDHOSTD_PORT", "9999"))
MAGIC = bytes([0x12, 0x34, 0x56, 0x78]) + b"SYNO"
REPLY = MAGIC + bytes([0x01, 0x04, 0x02, 0, 0, 0]) + bytes([0x11, 0x0a]) + b"DiskStation" + bytes([0x00]) + bytes([0x7c, 0x11]) + b"00:11:32:aa:bb:cc"


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "vuln" and data.startswith(MAGIC):
            s.sendto(REPLY, addr)
        elif MODE == "echo":
            s.sendto(data, addr)
        elif MODE == "other":
            s.sendto(b"Hello from a different service\r\n", addr)


if __name__ == "__main__":
    main()
