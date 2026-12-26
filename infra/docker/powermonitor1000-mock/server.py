#!/usr/bin/env python3
"""Rockwell PowerMonitor 1000 EtherNet/IP ListIdentity (CVE-2024-12371). PM1000_NAME overrides the product name."""
import os
import socketserver
import struct

MODE = os.environ.get("PM1000_MODE", "patched")
NAME = os.environ.get("PM1000_NAME", "1408-EM3A-ENT").encode()
MINOR = 19 if MODE == "vuln" else 20


def identity():
    item = struct.pack("<H", 1) + b"\x00" * 16  # protocol version, socket address
    item += struct.pack("<HHHBBHI", 1, 0x2B, 100, 4, MINOR, 0, 0x01020304)  # vendor, type, code, revision, status, serial
    item += bytes([len(NAME)]) + NAME + b"\x03"
    data = struct.pack("<HHH", 1, 0x000C, len(item)) + item
    return struct.pack("<HHII8sI", 0x0063, len(data), 0, 0, b"\x00" * 8, 0) + data


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        if self.request.recv(1024)[:2] == b"\x63\x00":
            self.request.sendall(identity())


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", int(os.environ.get("PM1000_PORT", "44818"))), Handler).serve_forever()
