#!/usr/bin/env python3
"""pcAnywhere status (UDP 5632) mock.

PCA_MODE:
  vuln     / answers the two-byte datagram "ST" with "ST"
  patched  / answers nothing
  other    / answers every datagram with "NO" (a different UDP service)
"""
import os
import socket

MODE = os.environ.get("PCA_MODE", "patched")
PORT = int(os.environ.get("PCA_PORT", "5632"))


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "vuln" and data == b"ST":
            s.sendto(b"ST", addr)
        elif MODE == "other":
            s.sendto(b"NO", addr)


if __name__ == "__main__":
    main()
