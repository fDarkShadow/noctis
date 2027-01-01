#!/usr/bin/env python3
"""Better Auth error page mock, markup taken from the released 1.1.15 (vuln) and 1.1.16 (patched) packages.

BETTER_AUTH_MODE   vuln | patched | echo (not Better Auth: every path reflects the parameter raw)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BETTER_AUTH_MODE", "patched")
PAGE = """<!DOCTYPE html>
<html lang="en">
<head><title>Authentication Error</title></head>
<body>
    <div class="error-container">
        <h1>Better Auth Error</h1>
        <div class="error-code">Error Code: <span id="errorCode">%s</span></div>
    </div>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        error = parse_qs(url.query).get("error", ["Unknown"])[0]
        if MODE == "echo":
            self._send(200, '<html><body><span id="errorCode">%s</span></body></html>' % error)
        elif url.path == "/api/auth/error":
            self._send(200, PAGE % (error if MODE == "vuln" else html.escape(error)))
        else:
            self._send(404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
