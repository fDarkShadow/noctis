#!/usr/bin/env python3
"""Twonky Server mock — GET /rpc/info_status.

TWK_MODE:
  vuln     /rpc/info_status answers 200 with the pipe-separated status keys, any other path 404
  patched  the console is password protected (401 everywhere)
  always   every path answers 200 with the status keys (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TWK_MODE", "patched")
STATUS = "serverkind|1\nserverplatform|linux\nversion|8.5.1\nfriendlyname|Twonky\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "always":
            return self._send(200, STATUS)
        if MODE == "patched":
            return self._send(401, "Unauthorized")
        if self.path == "/rpc/info_status":
            return self._send(200, STATUS)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
