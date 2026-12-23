#!/usr/bin/env python3
"""Zbtlink infosrvd (UDP/9992) mock: information request only.

ZBT_MODE: vuln (answers model;firmware;mac;...), patched (service gone: silent),
echo (another UDP service that sends the datagram back: must stay clean).
The real service replies to port 8897. The mock answers the sender instead
(the probe's source port, 8897), so the reply comes back through the published
container port.
"""
import os
import socket

MODE = os.environ.get("ZBT_MODE", "patched")
INFO = os.environ.get("ZBT_INFO", "WE826-T2;19.1101")

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 9992))
while True:
    data, peer = s.recvfrom(2048)
    if MODE == "echo":
        s.sendto(data, peer)
    elif MODE == "vuln" and len(data) == 19 and data[:3] == b"\x0c\x16\x1f":
        s.sendto(b"\x0c\x16\x1f" + INFO.encode() + b";020000000001;733752;;0;0;", peer)
