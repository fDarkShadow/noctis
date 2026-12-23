#!/usr/bin/env python3
"""SGLang expert backup mock: /server_info plus a ZMTP PULL socket on port 81.
MOCK_MODE: vuln, noport (vulnerable version, socket unreachable), disabled (feature off),
patched (0.5.15, socket unreachable), other (another product)."""
import os
import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
BACKUP_PORT = int(os.environ.get("SGLANG_BACKUP_PORT", "81"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/server_info" and MODE != "other":
            return self._send(200, json.dumps({
                "version": "0.5.15" if MODE == "patched" else "0.5.14",
                "enable_elastic_expert_backup": MODE != "disabled",
            }, separators=(",", ":")), "application/json")
        self._send(404, "Not Found")


class Pull(socketserver.BaseRequestHandler):
    """ZMTP 3.0 PULL socket, handshake only."""

    def handle(self):
        self.request.settimeout(5)
        try:
            if not self.request.recv(4096).startswith(b"\xff"):
                return
            self.request.sendall(b"\xff" + b"\x00" * 8 + b"\x7f\x03\x00NULL" + b"\x00" * 48)
            if b"PUSH" not in self.request.recv(4096):
                return
            ready = b"\x05READY\x0bSocket-Type\x00\x00\x00\x04PULL"
            self.request.sendall(b"\x04" + bytes([len(ready)]) + ready)
            while self.request.recv(4096):
                pass
        except OSError:
            return


class Backup(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    if MODE in ("vuln", "disabled"):
        threading.Thread(target=Backup(("0.0.0.0", BACKUP_PORT), Pull).serve_forever, daemon=True).start()
    serve(Handler, ThreadingHTTPServer)
