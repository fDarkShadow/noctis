#!/usr/bin/env python3
"""Minimal ICA Browser (UDP 1604) mock.

CITRIX_MODE: vuln (hello answered, published applications request answered with the 02 00 06 44 marker),
patched (hello answered, applications request ignored), catchall (every datagram answered with the marker).
"""
import os
import socket

MODE = os.environ.get("CITRIX_MODE", "patched")
PORT = int(os.environ.get("CITRIX_PORT", "1604"))
HELLO_REPLY = bytes.fromhex("3000013002fda8e300000000") + b"\x00" * 16
PA_REPLY = bytes.fromhex("3c00013202fda8e3") + b"\x02\x00\x06\x44" + b"Notepad\x00" + b"\x00" * 8


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(2048)
        if MODE == "catchall":
            s.sendto(PA_REPLY, addr)
        elif data[:1] == b"\x2a" and data[3:4] == b"\x32":
            if MODE == "vuln":
                s.sendto(PA_REPLY, addr)
        elif data[:1] == b"\x20" and data[3:4] == b"\x30":
            s.sendto(HELLO_REPLY, addr)


if __name__ == "__main__":
    main()
