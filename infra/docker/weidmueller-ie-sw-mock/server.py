#!/usr/bin/env python3
"""Weidmueller IE-SW managed switch Modbus/TCP mock (TCP 502), input registers (function 4).

WM_VENDOR    vendor name at 0x0010 (default "Weidmueller")
WM_PRODUCT   product name at 0x0030
WM_FIRMWARE  "major.minor.release.build" at 0x0051, one byte each
WM_MODE      "echo" echoes every frame back
"""
import os
import socketserver

VENDOR = os.environ.get("WM_VENDOR", "Weidmueller")
PRODUCT = os.environ.get("WM_PRODUCT", "IE-SW-VL08M")
FIRMWARE = bytes(int(x) for x in os.environ.get("WM_FIRMWARE", "3.5.36.0").split("."))
MODE = os.environ.get("WM_MODE", "")
PORT = int(os.environ.get("MODBUS_PORT", "502"))


def registers():
    mem = {}
    for base, text in ((0x10, VENDOR), (0x30, PRODUCT)):
        raw = text.encode().ljust(40, b"\0")
        for i in range(20):
            mem[base + i] = raw[2 * i : 2 * i + 2]
    mem[0x51] = FIRMWARE[0:2]
    mem[0x52] = FIRMWARE[2:4]
    return mem


class H(socketserver.BaseRequestHandler):
    def handle(self):
        mem = registers()
        while True:
            d = self.request.recv(256)
            if not d:
                return
            if MODE == "echo":
                self.request.sendall(d)
                continue
            if len(d) < 12 or d[7] != 4:
                continue
            addr = int.from_bytes(d[8:10], "big")
            qty = int.from_bytes(d[10:12], "big")
            if all(addr + i in mem for i in range(qty)):
                data = b"".join(mem[addr + i] for i in range(qty))
                pdu = bytes([4, len(data)]) + data
            else:
                pdu = b"\x84\x02"
            self.request.sendall(d[:2] + b"\0\0" + (len(pdu) + 1).to_bytes(2, "big") + d[6:7] + pdu)


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    S(("0.0.0.0", PORT), H).serve_forever()
