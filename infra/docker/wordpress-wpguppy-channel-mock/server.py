#!/usr/bin/env python3
"""WordPress with WPGuppy lite: 1.1.4 (vuln) runs channel-authorize without a token, 1.1.5 refuses."""
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("MOCK_VERSION_MODE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
PREFIX = os.environ.get("WP_PREFIX", "")
VERSION = "1.1.4" if VULN else "1.1.5"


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
            return self._send(200, "")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        if path == "/wp-content/plugins/wpguppy-lite/readme.txt":
            name = "Another plugin" if MODE == "other_product" else "One to one user Chat by WPGuppy"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, VERSION), "text/plain")
        denied = {"code": "invalid_token", "message": "Authentication failed", "data": {"status": 401}}
        if route == "/guppylite/v2/load-profile-info":
            if MODE == "no_proof":
                return self._send(403, "Forbidden", "text/html")
            return self._send(401, denied)
        if method == "POST" and route == "/guppylite/v2/channel-authorize":
            if MODE == "no_proof":
                return self._send(403, "Forbidden", "text/html")
            return self._send(200, "") if VULN else self._send(401, denied)
        return self._send(404, {"code": "rest_no_route"} if route else "Not found")

    def do_GET(self):
        self._handle("GET", {})

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        self._handle("POST", parse_qs(self.rfile.read(size).decode(errors="replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
