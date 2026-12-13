#!/usr/bin/env python3
"""GoAhead 2.5 /goform/formTest name parameter XSS mock (CVE-2023-53155).

GOAHEAD_FORM_MODE:
  vuln     /goform/formTest prints "Name: <name>" and "Address: <address>" raw
  patched  the values are HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no "Name: " label)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("GOAHEAD_FORM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "GoAhead-Webs"

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        elif parts.path == "/goform/formTest":
            name, addr = params.get("name", ""), params.get("address", "")
            if MODE != "vuln":
                name, addr = html.escape(name), html.escape(addr)
            self._send(200, "<html><body><h2>Form Test</h2>Name: %s<br>Address: %s</body></html>" % (name, addr))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
