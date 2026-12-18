#!/usr/bin/env python3
"""Quote of the Day (UDP 17) mock.

QOTD_MODE:
  vuln     / answers every datagram with a fortune-style quotation
  patched  / never replies
  echo     / sends back the datagram it receives (a reflector must not be reported)
  other    / answers with a fixed text that is not a quotation
"""
import os
import socket

MODE = os.environ.get("QOTD_MODE", "patched")
PORT = int(os.environ.get("QOTD_PORT", "17"))
QUOTE = b'"Imagination is more important than knowledge."\r\n\t\t-- Albert Einstein (1879-1955)\r\n'


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "vuln":
            s.sendto(QUOTE, addr)
        elif MODE == "echo":
            s.sendto(data, addr)
        elif MODE == "other":
            s.sendto(b"Hello from a different service\r\n", addr)


if __name__ == "__main__":
    main()
