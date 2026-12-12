#!/usr/bin/env python3
"""Goollery viewpic.php conversation_id / btopage XSS mock (CVE-2004-2245, CVE-2004-2246).

GL2246_MODE:
  vuln     <dir>/viewpic.php prints conversation_id and btopage unencoded
  patched  both are HTML-escaped
  echo     honeypot: every path prints every query value unencoded (no Goollery text)
GL2246_DIR: install folder, default "/goollery" ("/" = web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("GL2246_MODE", "patched")
DIR = os.environ.get("GL2246_DIR", "/goollery").rstrip("/")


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

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path == DIR + "/main.php":
            self._send(200, "<html><head><title>Goollery Album</title></head><body>Albums:</body></html>")
            return
        if parts.path == DIR + "/viewpic.php":
            conv = params.get("conversation_id", "")
            bto = params.get("btopage", "")
            if MODE != "vuln":
                conv, bto = html.escape(conv, quote=True), html.escape(bto, quote=True)
            self._send(200, "<html><head><title>Goollery Album</title></head><body>"
                            "<a href='viewpic.php?id=7&conversation_id=%s&btopage=%s'>back</a>"
                            "<p>%s</p><p>%s</p></body></html>" % (conv, bto, conv, bto))
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
