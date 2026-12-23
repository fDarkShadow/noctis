#!/usr/bin/env python3
"""yt-dlp-web-ui: POST /api/v1/execPlaylist. Error texts as returned by v4.0.0."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("YTDLPWEB_MODE", "patched") == "vuln"
AUTH = os.environ.get("YTDLPWEB_AUTH") == "1"  # authentication enabled
CATCHALL = os.environ.get("YTDLPWEB_CATCHALL") == "1"  # the same error for every request
DECODE = "json: cannot unmarshal number into Go value of type playlist.Metadata\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, "<title>yt-dlp Web UI</title>")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if CATCHALL:
            return self._send(500, DECODE)
        if self.path != "/api/v1/execPlaylist":
            return self._send(404, "404 page not found\n")
        if AUTH:
            return self._send(401, "invalid token\n")
        try:
            params = json.loads(data).get("params") or []
        except ValueError:
            return self._send(500, "invalid request\n")
        if VULN and "--version" in params:
            return self._send(500, DECODE)
        return self._send(500, "exit status 1\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
