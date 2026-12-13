#!/usr/bin/env python3
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("XCART_MODE", "patched") == "vuln"
DIR = os.environ.get("XCART_DIR", "/xcart")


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
        if urlsplit(self.path).path == DIR + "/install.php":
            self._send(200, "<html><head><title>X-Cart installation</title></head><body>"
                            "<h1>X-Cart installation wizard</h1></body></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if urlsplit(self.path).path == DIR + "/install.php" and form.get("current", [""])[0] == "3":
            v = form.get("params[mysqluser]", [""])[0]
            shown = v if VULN_MODE else escape(v)
            self._send(200, "<html><body><h1>X-Cart installation wizard</h1>"
                            "<p>Cannot connect to MySQL as user %s</p></body></html>" % shown)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
