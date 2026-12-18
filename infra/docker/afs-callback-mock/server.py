#!/usr/bin/env python3
"""AFS client callback port (7001/udp) version mock.

AFS_MODE:
  vuln     answers the version request with an Rx packet that carries "openafs 1.8.8" at offset 28
  patched  no reply
  echo     reflector: sends the request back unchanged
"""
import os
import socket

MODE = os.environ.get("AFS_MODE", "patched")
PORT = int(os.environ.get("AFS_PORT", "7001"))
REQ_PREFIX = bytes.fromhex("000003e7")


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "echo":
            s.sendto(data, addr)
        elif MODE == "vuln" and len(data) >= 32 and data.startswith(REQ_PREFIX):
            s.sendto(bytes(28) + b"openafs 1.8.8\x00", addr)


if __name__ == "__main__":
    main()
