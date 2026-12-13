#!/usr/bin/env python3
# Mock for KBPublisher 4.0 /?&sid=<value> reflected XSS.
#
# KBP_MODE
#   vuln     : sid is printed unescaped.
#   patched  : sid is HTML-escaped.
#   echo     : every path prints every query value unescaped, with no product marker.
#   other    : not KBPublisher (no marker), otherwise vuln behaviour.
# KBP_DIR  install folder, default "/kb" ("" = web root); other paths answer 404 (echo answers everywhere).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("KBP_MODE", "patched")
DIR = os.environ.get("KBP_DIR", "/kb")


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
        if parts.path not in (DIR + "/index.php", (DIR + "/") if DIR else "/"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        c = q.get("sid", "")
        shown = c if MODE in ("vuln", "other") else html.escape(c)
        marker = "" if MODE == "other" else "<h1>>KBPublisher<</h1><p>Knowledge base software</p>"
        self._send(200, "<html><body><div id=\"cat\" title=\"%s%s\">x</div>%s</body></html>"
                   % ("Category " if c else "Home", shown, marker))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
