#!/usr/bin/env python3
"""ATutor social module index_public.php search_friends_<n> reflected XSS mock.

ATUTOR_XSS_MODE:
  vuln     POST /ATutor/mods/_standard/social/index_public.php reflects search_friends_<n> unescaped
  patched  the field is HTML-escaped
  echo     honeypot: every POST answers its own body
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ATUTOR_XSS_MODE", "patched")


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
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace")
        if MODE == "echo":
            return self._send(200, raw)
        if urlsplit(self.path).path != "/ATutor/mods/_standard/social/index_public.php":
            return self._send(404, "Not found")
        form = parse_qs(raw)
        val = next((v[0] for k, v in form.items() if k.startswith("search_friends_")), "")
        shown = val if MODE == "vuln" else html.escape(val)
        self._send(200, '<html><body><input type="text" name="search_friends" value="' + shown + '"></body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
