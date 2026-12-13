#!/usr/bin/env python3
"""XOOPS formdhtmltextarea_preview.php mock — CVE-2011-4565 (text parameter XSS).

XOOPS_MODE:
  vuln     POST <dir>/include/formdhtmltextarea_preview.php prints the text parameter raw
  patched  the value is HTML-encoded
  echo     honeypot: every path prints every posted/query value raw
XOOPS_DIR: install folder, default "/xoops"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XOOPS_MODE", "patched")
DIR = os.environ.get("XOOPS_DIR", "/xoops")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _params(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query)
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            q.update(parse_qs(self.rfile.read(n).decode()))
        return parts.path, q

    def do_GET(self):
        self.do_POST()

    def do_POST(self):
        path, q = self._params()
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(sum(q.values(), [])))
            return
        if path != DIR + "/include/formdhtmltextarea_preview.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        val = q.get("text", [""])[0]
        if MODE != "vuln":
            val = html.escape(val)
        self._send(200, "<html><body><div id=\"preview\">%s</div></body></html>" % val)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
