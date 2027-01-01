#!/usr/bin/env python3
"""WordPress with GoDAM: the readme announces 1.4.6 (vuln) or 1.4.7 (patched)."""
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("MOCK_VERSION_MODE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
PREFIX = os.environ.get("WP_PREFIX", "")
VERSION = "1.4.6" if VULN else "1.4.7"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", extra=None):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, method, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html>ok</html>", "text/html")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        if path == "/wp-content/plugins/godam/readme.txt":
            name = "Another plugin" if MODE == "other_product" else "GoDAM - Organize WordPress Media Library"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, VERSION), "text/plain")
        return self._send(404, {"code": "rest_no_route"} if route else "Not found")

    def do_GET(self):
        self._handle("GET", {})

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        self._handle("POST", parse_qs(self.rfile.read(size).decode(errors="replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
