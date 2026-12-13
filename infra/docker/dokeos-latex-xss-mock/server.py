#!/usr/bin/env python3
"""Dokeos latex.php code XSS mock under /dokeos. DOKEOS_MODE: vuln (raw "code" written into an attribute of
main/inc/latex.php), patched (HTML-escaped, quotes included), echo (the raw "code" of every /dokeos/main/inc/ page is
written -> witness suppresses)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("DOKEOS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, query):
        v = (parse_qs(query).get("code") or [""])[0]
        if MODE == "patched":
            v = escape(v, quote=True)
        return "<html><body><img src=\"/dokeos/courses/latex.png\" alt=\"%s\"></body></html>" % v

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo" and u.path.startswith("/dokeos/main/inc/"):
            return self._send(200, self._page(u.query))
        if u.path != "/dokeos/main/inc/latex.php":
            return self._send(404, "Not found")
        self._send(200, self._page(u.query))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
