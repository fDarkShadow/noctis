#!/usr/bin/env python3
"""Echo service (UDP) mock.

ECHO_MODE:
  vuln     / sends back the datagram it receives
  patched  / never replies
  other    / answers every datagram with "NO"
"""
import os
import socket

MODE = os.environ.get("ECHO_MODE", "patched")
PORT = int(os.environ.get("ECHO_PORT", "7"))


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "vuln":
            s.sendto(data, addr)
        elif MODE == "other":
            s.sendto(b"NO", addr)


if __name__ == "__main__":
    main()
