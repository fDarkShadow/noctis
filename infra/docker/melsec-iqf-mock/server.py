#!/usr/bin/env python3
"""MELSEC iQ-F controller: Modbus/TCP on 502 (register read) and SLMP "Read Type Name" on 5007.

MELSEC_MODE: vuln = Modbus answers and the CPU is an FX5U; patched = the IP filter closes Modbus connections;
other = same protocols on an iQ-R CPU (not affected).
MELSEC_SLMP=off: the SLMP connection is closed without an answer.
"""
import os
import socketserver
import struct
import threading

MODE = os.environ.get("MELSEC_MODE", "patched")
MODEL = os.environ.get("MELSEC_MODEL", "R04CPU" if MODE == "other" else "FX5U-32MT/ES")


class Modbus(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        data = self.request.recv(260)
        if MODE == "patched" or len(data) < 12:
            return
        if data[7] == 3:
            self.request.sendall(data[:4] + struct.pack(">H", 5) + data[6:8] + b"\x02\x00\x00")
        else:
            self.request.sendall(data[:4] + struct.pack(">H", 3) + data[6:7] + bytes([data[7] | 0x80, 1]))


class Slmp(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        data = self.request.recv(260)
        if os.environ.get("MELSEC_SLMP") == "off" or len(data) < 15 or data[11:15] != b"\x01\x01\x00\x00":
            return
        payload = b"\x00\x00" + MODEL.ljust(16).encode() + struct.pack("<H", 0x4A29)
        self.request.sendall(b"\xd0\x00\x00\xff\xff\x03\x00" + struct.pack("<H", len(payload)) + payload)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    slmp = Server(("0.0.0.0", 5007), Slmp)
    threading.Thread(target=slmp.serve_forever, daemon=True).start()
    Server(("0.0.0.0", 502), Modbus).serve_forever()
