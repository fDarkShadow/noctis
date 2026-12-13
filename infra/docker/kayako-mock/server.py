#!/usr/bin/env python3
"""Kayako eSupport mock — CVE-2004-1412 (knowledgebase search searchm XSS).

Emulates index.php?_a=knowledgebase&_j=search&searchm=... under /, /support and
/support/esupport.

KAYAKO_MODE:
  vuln     searchm reflected raw (QoD 75).
  patched  searchm HTML-escaped.
  other    not Kayako: static page, nothing reflected.
  any      echoes every query value raw (an echo server — must stay clean).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("KAYAKO_MODE", "patched")
DIRS = ("", "/support", "/support/esupport")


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
        u = urlsplit(self.path)
        if not any(u.path == d + "/index.php" for d in DIRS):
            return self._send(404, "Not found")
        qs = parse_qs(u.query, keep_blank_values=True)
        if MODE == "any" and qs:
            vals = " ".join(v for vs in qs.values() for v in vs)
            return self._send(200, "<html><body>%s</body></html>" % vals)
        s = qs.get("searchm", [None])[0]
        if s is not None and MODE in ("vuln", "patched"):
            shown = s if MODE == "vuln" else html.escape(s)
            return self._send(200, "<html><body>Knowledgebase search: %s</body></html>" % shown)
        return self._send(200, "<html><body><h1>Helpdesk</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
