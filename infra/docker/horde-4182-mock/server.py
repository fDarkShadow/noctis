#!/usr/bin/env python3
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("HORDE4182_MODE", "patched") == "vuln"
DIR = os.environ.get("HORDE4182_DIR", "/imp")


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
        self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if self.path.split("?")[0] == DIR + "/test.php":
            s = form.get("server", [""])[0]
            shown = s if VULN_MODE else escape(s, quote=True)
            self._send(200, "<html><body><h1>IMP Test</h1><p>Unable to connect to %s</p></body></html>" % shown)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
