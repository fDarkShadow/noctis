#!/usr/bin/env python3
"""NitroShare Desktop file transfer server mock (TCP 40818).

Frames: int32 little-endian length (type byte + data), type (0 success, 1 error, 2 JSON), data.
NITROSHARE_MODE: vuln accepts any item name; patched rejects names with ".."; other answers
every frame with a success packet and is not NitroShare.
"""
import json
import os
import socketserver
import struct

MODE = os.environ.get("NITROSHARE_MODE", "patched")


def frame(ptype, data=b""):
    return struct.pack("<i", len(data) + 1) + bytes([ptype]) + data


class Handler(socketserver.StreamRequestHandler):
    timeout = 10

    def read_frame(self):
        head = self.rfile.read(4)
        if len(head) < 4:
            return None
        size = struct.unpack("<i", head)[0]
        if not 0 < size <= 65536:
            return None
        body = self.rfile.read(size)
        return body if len(body) == size else None

    def reply(self, data):
        self.wfile.write(data)
        self.wfile.flush()

    def handle(self):
        remaining = None
        try:
            while True:
                body = self.read_frame()
                if body is None:
                    return
                if MODE == "other":
                    self.reply(frame(0))
                    continue
                try:
                    obj = json.loads(body[1:])
                except ValueError:
                    obj = None
                if body[0] != 2 or not isinstance(obj, dict):
                    self.reply(frame(1, b"Unable to read JSON packet"))
                    return
                if remaining is None:
                    if not all(k in obj for k in ("name", "size", "count")):
                        self.reply(frame(1, b"Unable to read transfer header"))
                        return
                    remaining = int(obj["count"])
                    continue
                if MODE != "vuln" and ".." in str(obj.get("name", "")).split("/"):
                    self.reply(frame(1, b"Invalid item name"))
                    return
                remaining -= 1
                if remaining <= 0:
                    self.reply(frame(0))
                    return
        except OSError:
            return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 40818), Handler).serve_forever()
