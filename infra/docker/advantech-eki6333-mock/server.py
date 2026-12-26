#!/usr/bin/env python3
"""Advantech EKI-6333AC edgserver device query (TCP 5058). Reply layout as sent by firmware 1.6.5."""
import os
import socketserver
import struct

MODEL = os.environ.get("EKI_MODEL", "EKI-6333AC-2G")
VERSION = os.environ.get("EKI_VERSION", "1.6.5")


def reply():
    major, minor, patch = (int(x) for x in VERSION.split("."))
    name = (MODEL + "-F77943").encode()
    # Bytes 66..97 are a per-reply digest on the device; the offsets before the name are fixed.
    tail = bytes(32) + struct.pack(">III", len(name), 0, 0) + struct.pack(">I", len(name)) + name
    frame = bytearray(66) + tail
    frame[0:4] = b"MADA"
    struct.pack_into(">HH", frame, 8, 0x0120, 0x6333)
    struct.pack_into(">HHHHHHH", frame, 52, 0x8000, 64 + len(name), major, minor, patch, 4, 1)
    return bytes(frame)


# "1": the first query is left unanswered, as a busy device does.
DROP = [int(os.environ.get("EKI_DROP", "0"))]


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        try:
            while True:
                data = self.request.recv(56)
                if not data:
                    return
                if len(data) == 56 and data[0:4] == b"MADA" and data[52:54] == b"\0\0":
                    if DROP[0]:
                        DROP[0] -= 1
                        continue
                    self.request.sendall(reply())
        except OSError:
            return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 5058), Handler).serve_forever()
