#!/usr/bin/env python3
import os
import socketserver

MODE = os.environ.get("AIT_MODE", "patched")
PORT = int(os.environ.get("PORT", "5559"))

GREETING = b"\xff" + bytes(8) + b"\x7f\x03\x00" + b"NULL".ljust(20, b"\x00") + bytes(32)
READY = b"\x04\x1a\x05READY\x0bSocket-Type\x00\x00\x00\x04XSUB"


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        # modes: vuln | patched (not reachable) | otherbroker (ZeroMQ broker of another application)
        self.request.settimeout(15)
        if MODE == "patched":
            return
        try:
            if not self.request.recv(64).startswith(b"\xff"):
                return
            self.request.sendall(GREETING)
            if b"READY" not in self.request.recv(4096):
                return
            topics = [b"__commands__", b"telem_stream"] if MODE == "vuln" else [b"metrics", b"jobs"]
            frames = b"".join(bytes([0, len(t) + 1]) + b"\x01" + t for t in topics)
            self.request.sendall(READY + frames)
            self.request.recv(1)
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
