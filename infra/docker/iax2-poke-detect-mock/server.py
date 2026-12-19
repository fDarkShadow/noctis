#!/usr/bin/env python3
"""IAX2 (UDP 4569) POKE mock.

IAX_MODE:
  vuln     answers a POKE with a 12-byte PONG frame (type 6, subclass 3)
  ack      answers a POKE with a 12-byte ACK frame (type 6, subclass 4)
  patched  no reply
  echo     reflector: sends the request back unchanged
  other    12-byte reply with type 6 but subclass 0x0a (not PONG/ACK)
"""
import os
import socket

MODE = os.environ.get("IAX_MODE", "patched")
PORT = int(os.environ.get("IAX_PORT", "4569"))
POKE = bytes.fromhex("80000000000000000000061e")


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "echo":
            s.sendto(data, addr)
        elif data == POKE:
            sub = {"vuln": 3, "ack": 4, "other": 10}.get(MODE)
            if sub:
                s.sendto(bytes.fromhex("80010000") + bytes(6) + bytes([6, sub]), addr)


if __name__ == "__main__":
    main()
