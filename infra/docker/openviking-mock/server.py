#!/usr/bin/env python3
"""OpenViking mock: vuln serves the API without a key, patched requires one, other is a catch-all."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OPENVIKING_MODE", "patched")
STATUS = '{"status":"ok","result":{"initialized":true,"user":"default"},"error":null,"time":0.0,"usage":null}'
DENIED = ('{"status":"error","result":null,"error":{"code":"UNAUTHENTICATED",'
          '"message":"Missing API Key","details":{}},"time":0.0,"usage":null}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            # Answers every path with a status-shaped body: not OpenViking.
            self._send(200, STATUS)
        elif self.path == "/health":
            self._send(200, '{"status":"ok"}')
        elif self.path == "/api/v1/system/status":
            self._send(200, STATUS) if MODE == "vuln" else self._send(401, DENIED)
        else:
            self._send(404, '{"detail":"Not Found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
