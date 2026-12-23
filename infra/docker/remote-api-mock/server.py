#!/usr/bin/env python3
"""Remote API (WordPress plugin) mock. REMOTE_API_MODE:
vuln (unserializes the request) | inactive (readme only) | patched (nothing) |
other (every query answers 500) | gated (PHP 8 failure before unserialize, readme only)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("REMOTE_API_MODE", "patched")
README = "=== Remote API ===\nContributors: tott, automattic\nStable tag: trunk\n"
INVALID = '{"response":{"status":false,"result":{"message":"Invalid request string"}}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/remote-api/readme.txt":
            if MODE in ("vuln", "inactive", "gated"):
                return self._send(200, README, "text/plain")
            return self._send(404, "Not found")
        req = parse_qs(url.query).get("remote-api", [""])[0]
        if url.path != "/" or not req:
            return self._send(404, "Not found")
        if MODE in ("other", "gated"):
            return self._send(500, "There has been a critical error on this website.")
        if MODE != "vuln":
            return self._send(200, "<title>Just another WordPress site</title>")
        data = base64.b64decode(req[:-64])
        if data.startswith(b"O:"):
            return self._send(500, "There has been a critical error on this website.")
        return self._send(200, INVALID, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
