#!/usr/bin/env python3
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("MOCK_MODE", "patched") == "vuln"
DIR = os.environ.get("MOCK_DIR", "/forum")
# "elsewhere": the Referer is echoed raw, but outside the hidden "referer" field.
VARIANT = os.environ.get("MOCK_VARIANT", "")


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
        u = urlsplit(self.path)
        if u.path == DIR + "/index.php" and VARIANT == "elsewhere":
            self._send(200, "<html><body><p>%s</p></body></html>" % self.headers.get("Referer", ""))
        elif u.path == DIR + "/index.php":
            v = self.headers.get("Referer", "")
            shown = v if VULN_MODE else escape(v)
            self._send(200, "<html><body><form><input type='hidden' name='referer' value='%s'></form></body></html>" % shown)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
