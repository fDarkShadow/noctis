#!/usr/bin/env python3
"""ChatDev backend mock: /openapi.json, the /ws WebSocket greeting and the upload endpoint.
Modes: vuln (file name kept as sent), patched (base name only), other."""
import os
import json
import re
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("CHATDEV_MODE", "patched")
SESSIONS = set()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if MODE == "other":
            self._send(404, "Not found")
        elif self.path == "/openapi.json":
            self._send(200, '{"openapi":"3.1.0","info":{"title":"DevAll Workflow Server","version":"1.0.0"}}',
                       "application/json")
        elif self.path == "/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
            sid = str(uuid.uuid4())
            SESSIONS.add(sid)
            message = json.dumps({"type": "connection", "data": {"session_id": sid, "status": "connected"}}).encode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
            self.end_headers()
            self.wfile.write(bytes([0x81, len(message)]) + message)
            self.wfile.flush()
            self.close_connection = True
            self.connection.settimeout(20)
            try:
                self.connection.recv(64)
            except OSError:
                pass
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        found = re.search(rb'filename="([^"]*)"', data)
        sid = self.path.rsplit("/", 1)[-1]
        if MODE == "other" or not self.path.startswith("/api/uploads/") or not found:
            self._send(404, "Not found")
        elif sid not in SESSIONS:
            self._send(400, '{"detail":"Session not connected"}', "application/json")
        else:
            name = found[1].decode()
            if MODE != "vuln":
                name = name.replace("\\", "/").rsplit("/", 1)[-1]
            self._send(200, json.dumps({"attachment_id": uuid.uuid4().hex, "name": name, "mime_type": "text/plain",
                                        "size": 6}, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
