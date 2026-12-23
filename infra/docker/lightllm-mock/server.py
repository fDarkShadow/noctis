#!/usr/bin/env python3
"""LightLLM PD master control channels: vuln (/pd_report, /kv_move_status), legacy (only /kv_move_status, text frames), patched (426), catchall.
Config server (CVE-2026-90919): GET /registered_visual_objects and /visual_register (vuln only)."""
import os
import base64
import hashlib
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("LIGHTLLM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if (self.headers.get("Upgrade") or "").lower() != "websocket":
            if self.path == "/registered_visual_objects":
                return self._send(200, '{"data":"gAR9lC4="}', "application/json")
            return self._send(404, "Not found")
        paths = ["/kv_move_status"] if MODE == "legacy" else ["/pd_report", "/kv_move_status", "/visual_register"]
        if MODE == "patched" and self.path in ("/pd_report", "/pd_register"):
            return self._send(426, "")
        if MODE != "catchall" and (MODE == "patched" or self.path not in paths):
            return self._send(403, "")
        accept = base64.b64encode(hashlib.sha1(
            (self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.close_connection = True
        if MODE == "vuln":
            self._frame()

    def _frame(self):
        """Read one masked binary frame and follow only the urlopen() pickle the check sends."""
        self.connection.settimeout(10)
        try:
            head = self.rfile.read(2)
            if len(head) < 2 or head[0] != 0x82:
                return
            size = head[1] & 0x7F
            if size == 126:
                size = int.from_bytes(self.rfile.read(2), "big")
                if size < 126:  # non-minimal length: hypercorn (wsproto) rejects the frame
                    return
            mask = self.rfile.read(4)
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(min(size, 2048))))
            m = re.match(rb"curllib\.request\nurlopen\n\(V(http://\S+)\ntR\.$", data)
            if m:
                urllib.request.urlopen(m.group(1).decode(), timeout=5).read()
        except OSError:
            pass


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
