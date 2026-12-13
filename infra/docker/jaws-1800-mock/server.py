#!/usr/bin/env python3
"""JAWS Glossary gadget term XSS mock (CVE-2005-1800).

JAWS_MODE:
  vuln     <dir>/index.php?gadget=Glossary&action=ViewTerm|view&term=X prints X raw next to "Term does not exists"
  patched  X is HTML-encoded
  echo     catch-all: every path prints the term value raw with the same message
JAWS_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("JAWS_MODE", "patched")
DIR = os.environ.get("JAWS_DIR", "").rstrip("/")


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
        if MODE != "echo" and parts.path != DIR + "/index.php":
            self._send(404, "<html><body>Not Found</body></html>")
            return
        q = parse_qs(parts.query)
        if q.get("gadget", [""])[0] != "Glossary" and MODE != "echo":
            self._send(200, "<html><body>JAWS home</body></html>")
            return
        term = q.get("term", [""])[0]
        if MODE == "patched":
            term = html.escape(term)
        self._send(200, "<html><body><div class=\"error\">Term does not exists: %s</div></body></html>" % term)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
