#!/usr/bin/env python3
"""One to one user Chat by WPGuppy. GUPPY_MODE: vuln (1.1.4) | patched (1.1.5).
GUPPY_VARIANT: blocked (route filtered) | token (1.1.4 readme, route refused) | other (another plugin)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

VULN = os.environ.get("GUPPY_MODE", "patched") == "vuln"
VARIANT = os.environ.get("GUPPY_VARIANT", "")


class Handler(Base):
    def do_GET(self):
        if urlsplit(self.path).path != "/wp-content/plugins/wpguppy-lite/readme.txt":
            return self._send(404, "Not found")
        name = "Another Chat" if VARIANT == "other" else "One to one user Chat by WPGuppy"
        version = "1.1.4" if VULN else "1.1.5"
        self._send(200, f"=== {name} ===\nContributors: x\nStable tag: {version}\n")

    def do_POST(self):
        query = parse_qs(urlsplit(self.path).query)
        if query.get("rest_route") != ["/guppylite/v2/user-typing"]:
            return self._send(404, "Not found")
        if VARIANT == "blocked":
            return self._send(403, "Blocked")
        if VULN and VARIANT != "token":
            return self._send(200, '"ok"', "application/json")
        self._send(401, '{"code":"invalid_token","message":"Authentication failed","data":{"status":401}}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
