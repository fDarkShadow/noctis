#!/usr/bin/env python3
"""Advantech EKI edgserver device query (TCP 5058). Reply layout as sent by firmware 1.06.01."""
import os
import socketserver
import struct

MODEL = os.environ.get("EKI_MODEL", "EKI-1242EIMS")
VERSION = os.environ.get("EKI_VERSION", "2.00.01")
# "off": the state after the factory reset, nothing answers (the port only stays open
# for the test harness).
EDGSERVER = os.environ.get("EKI_EDGSERVER", "on")


def reply():
    major, minor, _ = (int(x) for x in VERSION.split("."))
    frame = bytearray(180)
    frame[0:4] = b"MADA"
    struct.pack_into(">HH", frame, 8, 0x0113, 0x1703)
    struct.pack_into(">HHHHH", frame, 52, 0x8000, 124, major, minor, 1)
    frame[168:180] = MODEL.encode()[:12].ljust(12, b"\0")
    return bytes(frame)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        if EDGSERVER == "off":
            return
        self.request.settimeout(10)
        try:
            while True:
                data = self.request.recv(56)
                if not data:
                    return
                if len(data) == 56 and data[0:4] == b"MADA" and data[52:54] == b"\0\0":
                    self.request.sendall(reply())
        except OSError:
            return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 5058), Handler).serve_forever()
