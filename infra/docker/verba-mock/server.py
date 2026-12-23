#!/usr/bin/env python3
"""Verba 2.1.3 mock (CVE-2026-65318), modelled on semitechnologies/verba.

VERBA_MODE: vuln (connects to the Custom address of an import message), filtered (accepts the WebSocket but never
connects), patched (Demo mode: WebSocket refused) or other (a different /api/health).
"""
import os
import json
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VERBA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/api/health":
            if MODE == "other":
                self._send(200, '{"message":"Alive!"}')
            else:
                production = "Demo" if MODE == "patched" else "Local"
                self._send(200, json.dumps({"message": "Alive!", "production": production, "gtag": "",
                                            "deployments": {}, "default_deployment": ""}, separators=(",", ":")))
        elif self.path == "/ws/import_files" and self.headers.get("Upgrade", "").lower() == "websocket":
            if MODE == "patched":
                self._send(403, "")
            else:
                self._websocket()
        else:
            self._send(404, '{"detail":"Not Found"}')
        self.close_connection = True

    def _websocket(self):
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.end_headers()
        self.wfile.flush()
        self.connection.settimeout(10)
        try:
            head = self.rfile.read(2)
            if len(head) < 2:
                return
            length = head[1] & 0x7F
            if length == 126:
                length = int.from_bytes(self.rfile.read(2), "big")
            mask = self.rfile.read(4)
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(length)))
            batch = json.loads(data)
            json.loads(batch["chunk"])
            url = batch["credentials"]["url"]
            if MODE == "vuln" and batch["credentials"]["deployment"] == "Custom":
                urllib.request.urlopen("http://" + url.split("#")[0], timeout=5).read()
        except (OSError, ValueError, KeyError):
            pass


if __name__ == "__main__":
    serve(Handler, HTTPServer)
