#!/usr/bin/env python3
"""Mock for TWiki < 5.0.2 TemplateLogin login script XSS (CVE-2011-1838).

Modes (TWIKI_1838_MODE):
  vuln     login script writes the raw query string into the page.
  echo     reflector: login raw AND every other path echoes the query (TN: witness).
  patched  query string HTML-encoded.
TWIKI_1838_BASE (default /twiki/bin): script directory.
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TWIKI_1838_MODE", "patched")
BASE = os.environ.get("TWIKI_1838_BASE", "/twiki/bin").rstrip("/")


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
        if u.path == BASE + "/view":
            self._send(200, "<html><head><title>Main.WebHome - TWiki</title></head><body>"
                       "<div>Powered by TWiki</div></body></html>")
        elif u.path == BASE + "/login/Main/WebHome":
            shown = raw if MODE in ("vuln", "echo") else html.escape(raw)
            self._send(200, "<html><head><title>Login - TWiki</title><style>/* %s */</style></head>"
                       "<body><form>Please log in</form></body></html>" % shown)
        elif MODE == "echo":
            self._send(200, "<html><body>" + raw + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
