#!/usr/bin/env python3
"""JAMWiki Special:Login message parameter XSS mock (CVE-2010-5054).

JAMWIKI_MODE:
  vuln     <dir>/en/Special:Login?message=X prints X raw
  patched  X is HTML-encoded
  echo     honeypot: every path prints the whole request back raw, StartingPoints says JAMWiki
JAMWIKI_DIR: install folder, default "/jamwiki"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("JAMWIKI_MODE", "patched")
DIR = os.environ.get("JAMWIKI_DIR", "/jamwiki")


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
        path = unquote(parts.path)
        if MODE == "echo":
            self._send(200, "<html><body><h1>JAMWiki</h1>%s</body></html>" % unquote(self.path))
        elif path == DIR + "/en/StartingPoints":
            self._send(200, "<html><head><title>StartingPoints</title></head><body><a href=\"/\">JAMWiki</a></body></html>")
        elif path == DIR + "/en/Special:Login":
            msg = parse_qs(parts.query).get("message", [""])[0]
            shown = msg if MODE == "vuln" else html.escape(msg)
            self._send(200, "<html><body><div class=\"message\">%s</div><form>Login</form></body></html>" % shown)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
