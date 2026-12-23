#!/usr/bin/env python3
"""SGLang disaggregated diffusion head mock (CVE-2026-93088): a ZeroMQ ROUTER
on port 5555, spoken as raw ZMTP 3.0.

SGLANG_DIFFUSION_MODE: vuln (runs time.sleep), patched (never executes, answers
every message "ignored"), silent (ROUTER that never answers), echo (returns what
it receives).
"""
import os
import pickle
import re
import socketserver
import time

MODE = os.environ.get("SGLANG_DIFFUSION_MODE", "patched")


class Head(socketserver.BaseRequestHandler):
    def _read(self, n):
        data = b""
        while len(data) < n:
            chunk = self.request.recv(n - len(data))
            if not chunk:
                raise OSError("closed")
            data += chunk
        return data

    def _frame(self):
        flags, size = self._read(2)
        return flags, self._read(size)

    def handle(self):
        self.request.settimeout(30)
        try:
            if MODE == "echo":
                for chunk in iter(lambda: self.request.recv(4096), b""):
                    self.request.sendall(chunk)
                return
            mine = b"\x05READY\x0bSocket-Type\x00\x00\x00\x06ROUTER"
            # libzmq sends READY right behind its greeting.
            self.request.sendall(b"\xff" + b"\x00" * 8 + b"\x7f\x03\x00NULL" + b"\x00" * 48
                                 + b"\x04" + bytes([len(mine)]) + mine)
            if not self._read(64).startswith(b"\xff"):
                return
            _, ready = self._frame()
            if b"READY" not in ready:
                return
            while True:
                flags, body = self._frame()
                if flags & 1:
                    continue
                if MODE == "silent":
                    continue
                m = re.fullmatch(rb"ctime\nsleep\n\(I(\d)\ntR\.", body)
                if m and MODE == "vuln":
                    time.sleep(int(m.group(1)))
                reply = pickle.dumps({"status": "ignored"})
                self.request.sendall(b"\x01\x00\x00" + bytes([len(reply)]) + reply)
        except OSError:
            return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 5555), Head).serve_forever()
