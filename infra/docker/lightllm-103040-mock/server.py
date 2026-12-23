#!/usr/bin/env python3
"""LightLLM router profiler mock (CVE-2026-103040): a TCP server speaking the few rpyc 6 frames the check uses.
vuln: pickle enabled; patched: pickle disabled; other: a different RPyC service with pickle enabled."""
import os
import socketserver
import struct

MODE = os.environ.get("LIGHTLLM_MODE", "patched")
NAME = "rpyc.core.service.SlaveService" if MODE == "other" else \
    "lightllm.server.router.profiler_service.RouterProfilerService"


def text(s):
    return b"\x08\x0e" + bytes([len(s)]) + s.encode()


def number(n):
    d = str(n).encode()
    return b"\x16" + bytes([len(d)]) + d


ID_PACK = b"\x12" + text(NAME) + number(303544400) + number(140537533080512)
GETROOT = bytes.fromhex("0001115111531152020a")


class Handler(socketserver.BaseRequestHandler):
    def read(self, size):
        data = b""
        while len(data) < size:
            chunk = self.request.recv(size - len(data))
            if not chunk:
                raise ConnectionError
            data += chunk
        return data

    def reply(self, data):
        self.request.sendall(struct.pack(">IB", len(data), 0) + data + b"\n")

    def handle(self):
        self.request.settimeout(10)
        try:
            while True:
                size, _ = struct.unpack(">IB", self.read(5))
                if size > 4096:
                    return
                frame = self.read(size + 1)
                if frame == GETROOT[1:]:
                    self.reply(bytes.fromhex("0211511154") + ID_PACK)
                elif ID_PACK in frame and frame.startswith(bytes.fromhex("011152115e115211115312")):
                    reason = "pickling is disabled" if MODE == "patched" else "cannot pickle '_thread.lock' object"
                    self.reply(bytes.fromhex("031152") + text(reason))
                else:
                    return
        except (OSError, ConnectionError):
            pass


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    Server(("0.0.0.0", 9000), Handler).serve_forever()
