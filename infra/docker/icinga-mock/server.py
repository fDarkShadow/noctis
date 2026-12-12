#!/usr/bin/env python3
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("ICINGA_MODE", "patched") == "vuln"
DIR = os.environ.get("ICINGA_DIR", "/icinga")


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
        if u.path == DIR + "/cgi-bin/config.cgi":
            q = parse_qs(u.query)
            exp = q.get("expand", [""])[0]
            shown = exp if VULN_MODE else escape(exp)
            self._send(200, "<html><body><h2>Configuration</h2>"
                            "<p>Expand: %s</p></body></html>" % shown)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
