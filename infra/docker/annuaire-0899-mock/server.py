#!/usr/bin/env python3
"""Annuaire PHP mock — CVE-2012-0899 (referencement/sites_inscription.php url XSS).

ANNUAIRE_MODE:
  vuln     sites_inscription.php prints the url parameter raw in the form
  patched  the value is HTML-encoded
  echo     honeypot: every path prints every query value raw
ANNUAIRE_DIR: install folder, default "/annuaire"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ANNUAIRE_MODE", "patched")
DIR = os.environ.get("ANNUAIRE_DIR", "/annuaire")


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
        q = parse_qs(parts.query)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(sum(q.values(), [])))
            return
        if parts.path == DIR + "/admin/index.php":
            self._send(200, "<html><head><title>Annuaire - administration</title></head><body>Annuaire</body></html>")
        elif parts.path == DIR + "/referencement/sites_inscription.php":
            val = q.get("url", [""])[0]
            if MODE != "vuln":
                val = html.escape(val)
            self._send(200, '<html><head><title>Annuaire - inscription</title></head><body>'
                            '<a href="compte_annu.php">compte</a><form><input name="url" value="%s"></form>'
                            '</body></html>' % val)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
