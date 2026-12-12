#!/usr/bin/env python3
"""Coppermine Photo Gallery help.php h/t parameter XSS mock (CVE-2010-4693).

COPPERMINE_MODE:
  vuln     <dir>/help.php?base=1 base64-decodes and unserializes h and t, prints "<h1>h</h1>t" raw
  patched  the decoded values are HTML-encoded
  echo     honeypot: every path prints the raw query string
COPPERMINE_DIR: install folder, default "/coppermine"; other paths answer 404 (echo answers everywhere).
"""
import base64
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("COPPERMINE_MODE", "patched")
DIR = os.environ.get("COPPERMINE_DIR", "/coppermine")


def unser(value):
    raw = value + "=" * (-len(value) % 4)
    try:
        text = base64.b64decode(raw).decode()
    except Exception:
        return ""
    m = re.fullmatch(r's:(\d+):"(.*)";', text, re.S)
    return m.group(2) if m and int(m.group(1)) == len(m.group(2)) else ""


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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % parts.query)
            return
        if parts.path != DIR + "/help.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = parse_qs(parts.query)
        head = unser(q.get("h", [""])[0])
        text = unser(q.get("t", [""])[0])
        if MODE != "vuln":
            head, text = html.escape(head), html.escape(text)
        self._send(200, "<html><body><h1>%s</h1>%s</body></html>" % (head, text))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
