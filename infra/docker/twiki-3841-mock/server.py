#!/usr/bin/env python3
"""Mock for TWiki < 5.0.1 view script rev XSS (CVE-2010-3841).

Modes (TWIKI_3841_MODE):
  vuln     rev written back raw.
  echo     reflector: view raw AND every other path also echoes the query (TN: witness).
  patched  rev HTML-encoded.
TWIKI_3841_BASE (default /twiki/bin): script directory.
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TWIKI_3841_MODE", "patched")
BASE = os.environ.get("TWIKI_3841_BASE", "/twiki/bin").rstrip("/")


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
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if u.path == BASE + "/view":
            rev = q.get("rev", [""])[0]
            shown = rev if MODE in ("vuln", "echo") else html.escape(rev)
            self._send(200, "<html><head><title>Main.WebHome - TWiki</title></head><body>"
                       f"<h1>Welcome</h1><a href='{BASE}/view/Main/WebHome?rev={shown}'>revision</a>"
                       "<div>Powered by TWiki</div></body></html>")
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
