#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CFORMS_MODE", "patched") == "vuln"
BASE = "/wp-content/plugins/cforms"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == BASE + "/readme.txt":
            return self._send(200, "=== cforms ===\nStable tag: 11.5\n", "text/plain")
        self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        if urlsplit(self.path).path != BASE + "/lib_ajax.php":
            return self._send(404, "<html><body>404 Not Found</body></html>")
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode()) if n else {}
        rs = form.get("rs", [""])[0]
        shown = rs if VULN_MODE else escape(rs)
        self._send(200, "-:%s not callable" % shown, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
