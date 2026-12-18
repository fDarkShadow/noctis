#!/usr/bin/env python3
"""Amanda backup client (amandad) UDP mock.

AMANDA_MODE:
  vuln     answers a REQ with "Amanda 2.5 NAK ..." (unknown service)
  patched  service not running: no reply
  echo     honeypot: sends the request back unchanged
AMANDA_PORT: UDP port, default 10080.
"""
import os
import socket

MODE = os.environ.get("AMANDA_MODE", "patched")
PORT = int(os.environ.get("AMANDA_PORT", "10080"))


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "echo":
            s.sendto(data, addr)
        elif MODE == "vuln" and data.startswith(b"Amanda "):
            s.sendto(b"Amanda 2.5 NAK HANDLE 000-65637373 SEQ 954568800\nERROR unknown service\n", addr)


if __name__ == "__main__":
    main()
