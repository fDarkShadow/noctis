#!/usr/bin/env python3
"""TeamSpeak 3 server mock (UDP 9987).

TS3_MODE:
  vuln     answers the TS3INIT1 handshake with a 16-byte TS3INIT1 reply
  long     answers with a 32-byte TS3INIT1 reply
  patched  no reply
  echo     reflector: sends the request back unchanged (34 bytes, must not be reported)
  other    16-byte reply without the TS3INIT1 magic
"""
import os
import socket

MODE = os.environ.get("TS3_MODE", "patched")
PORT = int(os.environ.get("TS3_PORT", "9987"))
REQ = bytes.fromhex("545333494e495431006500008807954b40005897092df7bbb2120000000000000000")


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "echo":
            s.sendto(data, addr)
        elif data == REQ:
            out = {
                "vuln": b"TS3INIT1" + bytes(8),
                "long": b"TS3INIT1" + bytes(24),
                "other": b"HELLO123" + bytes(8),
            }.get(MODE)
            if out:
                s.sendto(out, addr)


if __name__ == "__main__":
    main()
