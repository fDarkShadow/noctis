#!/usr/bin/env python3
# Mock for the Cachelogic Expired and Deleted Domain script, stats.php ext reflected XSS.
#
# CED_MODE
#   vuln     : ext is printed unescaped inside an input attribute.
#   patched  : ext is HTML-escaped.
#   echo     : every path prints every query value unescaped, with no product marker.
#   other    : not the product (no marker), otherwise vuln behaviour.
# CED_DIR  install folder, default "/demo" ("" = web root); other paths answer 404 (echo answers everywhere).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CED_MODE", "patched")
DIR = os.environ.get("CED_DIR", "/demo")
TITLE = "<h1>Cachelogic Expired and Deleted Domain Manager</h1>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(q.values()))
            return
        marker = "" if MODE == "other" else ">Cachelogic Expired and Deleted Domain Manager<"
        if parts.path == DIR + "/index.php":
            self._send(200, "<html><body>%s</body></html>" % marker)
            return
        if parts.path == DIR + "/stats.php":
            v = q.get("ext", "")
            shown = v if MODE in ("vuln", "other") else html.escape(v)
            self._send(200, "<html><body>%s<input name='ext' value='%s'></body></html>" % (marker, shown))
            return
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
