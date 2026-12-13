#!/usr/bin/env python3
"""i-Gallery igallery.asp d XSS mock under /igallery. IGALLERY_MODE: vuln (raw "d" written into the page), patched
(HTML-escaped), echo (the raw "d" of every /igallery/ page is written -> witness suppresses)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("IGALLERY_MODE", "patched")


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
        v = (parse_qs(query).get("d") or [""])[0]
        if MODE == "patched":
            v = escape(v, quote=True)
        return "<html><head><title>i-Gallery</title></head><body><a href=\"igallery.asp?d=%s\">up</a></body></html>" % v

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo" and u.path.startswith("/igallery/"):
            return self._send(200, self._page(u.query))
        if u.path != "/igallery/igallery.asp":
            return self._send(404, "Not found")
        self._send(200, self._page(u.query))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
