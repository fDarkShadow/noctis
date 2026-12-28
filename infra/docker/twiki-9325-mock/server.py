#!/usr/bin/env python3
"""Mock for TWiki 6.0.1 view script query string XSS (CVE-2014-9325).

Modes (TWIKI_9325_MODE):
  vuln     the view script writes the raw query string into the page.
  echo     reflector: view raw AND every other path echoes the query (TN: witness).
  notwiki  the view path writes the raw query into a page that is not a TWiki page.
  patched  query string HTML-encoded.
TWIKI_9325_BASE (default /twiki/bin): script directory.
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TWIKI_9325_MODE", "patched")
BASE = os.environ.get("TWIKI_9325_BASE", "/twiki/bin").rstrip("/")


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
        raw = urllib.parse.unquote(u.query)
        if u.path == BASE + "/view/Main/TWikiPreferences" and MODE == "notwiki":
            self._send(200, "<html><body>" + raw + "</body></html>")
        elif u.path == BASE + "/view/Main/TWikiPreferences":
            shown = raw if MODE in ("vuln", "echo") else html.escape(raw)
            self._send(200, "<html><head><title>TWikiPreferences - TWiki</title><style>/* %s */</style></head>"
                       "<body><div>Powered by TWiki</div></body></html>" % shown)
        elif MODE == "echo":
            self._send(200, "<html><body>" + raw + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
