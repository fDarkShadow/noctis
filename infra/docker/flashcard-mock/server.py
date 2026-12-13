#!/usr/bin/env python3
"""Mock for FlashCard 2.6.5/3.0.1 cPlayer.php id XSS (CVE-2010-1872).

Modes (FLASHCARD_MODE):
  vuln     id written into the page unencoded.
  echo     FlashCard look-alike behind a reflector: every other path also
           echoes the query (TN: witness).
  patched  id HTML-encoded.
FLASHCARD_DIR (default ""): install directory ("" = web root).
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FLASHCARD_MODE", "patched")
BASE = os.environ.get("FLASHCARD_DIR", "").rstrip("/")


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
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if u.path == BASE + "/index.php":
            self._send(200, "<html><head><TITLE>FlashCard 3.0.1</TITLE></head><body>Cards</body></html>")
        elif u.path == BASE + "/cPlayer.php":
            val = q.get("id", [""])[0]
            shown = val if MODE in ("vuln", "echo") else html.escape(val)
            self._send(200, '<html><body><input type="hidden" name="id" value="%s"></body></html>' % shown)
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
