#!/usr/bin/env python3
import os
import json
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("PMF35672_MODE", "patched") == "vuln"
VARIANT = os.environ.get("PMF35672_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        prefix = "/faq" if VARIANT == "subdir" else ""
        if self.path == prefix + "/index.php":
            meta = "" if VARIANT == "other" else '<meta name="application-name" content="phpMyFAQ 4.1.2">'
            self._send(200, "<html><head>%s</head><body>FAQ</body></html>" % meta)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._body()
        prefix = "/faq" if VARIANT == "subdir" else ""
        if self.path != prefix + "/api/v3.1/faq/create":
            self._send(404, '{"error":"Not Found"}', "application/json")
            return
        token = self.headers.get("x-pmf-token")
        if VARIANT == "parse_first":
            self._send(200, "Syntax error")
        elif VULN and token == "":
            self._send(200, "Syntax error")
        else:
            self._send(401, '{"error":"Unauthorized access"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
