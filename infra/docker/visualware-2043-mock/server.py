#!/usr/bin/env python3
"""Visualware MyConnection Server /db/historyitem bt XSS mock (CVE-2015-2043).

VISUALWARE2043_MODE:
  vuln     bt is printed unescaped inside an inline script
  patched  bt is HTML/JS-escaped
  echo     honeypot: every path prints every query value unescaped (names the product)
VISUALWARE2043_DIR: location prefix, default "" (web root); other paths answer 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("VISUALWARE2043_MODE", "patched")
DIR = os.environ.get("VISUALWARE2043_DIR", "")

ADMIN = ("<html><head><title>MyConnection Server</title></head><body>"
         "<a>Administration</a><p>Visualware, Inc.</p></body></html>")


class Handler(BaseHTTPRequestHandler):
    server_version = "Visualware"
    sys_version = ""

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
        params = parse_qsl(parts.query, keep_blank_values=True)
        if MODE == "echo":
            self._send(200, "<html><head><title>MyConnection Server</title></head><body>"
                            "<a>Administration</a><p>Visualware, Inc.</p>%s</body></html>"
                       % " ".join(v for _, v in params))
        elif parts.path == DIR + "/admin":
            self._send(200, ADMIN)
        elif parts.path == DIR + "/db/historyitem":
            bt = dict(params).get("bt", "")
            if MODE != "vuln":
                bt = html.escape(bt)
            self._send(200, "<html><head><title>MyConnection Server</title></head><body>"
                            "<script>showItem('%s');</script></body></html>" % bt)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
