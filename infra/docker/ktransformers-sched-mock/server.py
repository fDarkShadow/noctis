#!/usr/bin/env python3
"""ktransformers balance_serve scheduler mock (CVE-2026-63767): minimal ZMTP 3.0 ROUTER on port 5555.

KT_MODE: vuln (answers a pickled "Unknown method"), patched (the same server bound to 127.0.0.1, as the fix does),
json (a ROUTER that answers JSON, never pickle), banner (another service: greets with a text line).
"""
import os
import pickle
import socketserver
import time

MODE = os.environ.get("KT_MODE", "patched")
GREETING = b"\xff" + b"\0" * 7 + b"\x01\x7f\x03\x01" + b"NULL".ljust(20, b"\0") + b"\0" * 32


def ready():
    body = b"\x05READY\x0bSocket-Type" + (6).to_bytes(4, "big") + b"ROUTER"
    return bytes([4, len(body)]) + body


class Handler(socketserver.BaseRequestHandler):
    def _read(self):
        self.request.settimeout(1)
        data = b""
        try:
            while True:
                chunk = self.request.recv(4096)
                if not chunk:
                    break
                data += chunk
                self.request.settimeout(0.2)
        except OSError:
            pass
        return data

    def handle(self):
        if MODE == "banner":
            self.request.sendall(b"220 mail.example.test ESMTP\r\n")
            time.sleep(1)
            return
        if not self._read().startswith(b"\xff"):
            return
        self.request.sendall(GREETING + ready())
        if b"noctis_probe" not in self._read():
            return
        if MODE != "json":
            reply = pickle.dumps({"status": "error", "message": "Unknown method"}, protocol=4)
        else:
            reply = b'{"status": "error", "message": "bad request"}'
        self.request.sendall(b"\x01\x00\x00" + bytes([len(reply)]) + reply)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("127.0.0.1" if MODE == "patched" else "0.0.0.0", 5555), Handler).serve_forever()
