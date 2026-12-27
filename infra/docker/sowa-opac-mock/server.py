#!/usr/bin/env python3
"""SOWA OPAC mock for CVE-2024-6050 (reflected search input).

vuln mode (SOWA_MODE=vuln) prints the fauthor filter raw, patched mode escapes it. SOWA_VERSION sets the footer
version, SOWA_REFLECT=0 keeps the input escaped on a vulnerable version (version-only host), SOWA_ENTRY moves the
catalogue script.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SOWA_MODE", "patched") == "vuln"
VERSION = os.environ.get("SOWA_VERSION", "6.2.11" if VULN else "6.2.12")
REFLECT = VULN and os.environ.get("SOWA_REFLECT", "1") == "1"
ENTRY = os.environ.get("SOWA_ENTRY", "/index.php")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != ENTRY:
            self._send(404, "Not found", "text/plain")
            return
        author = parse_qs(url.query).get("fauthor", [""])[0]
        if not REFLECT:
            author = html.escape(author)
        self._send(200, "<html><head><title>SOWA OPAC : Biblioteka</title></head><body>"
                        f'<form><input name="KatID" value="0"><input name="fauthor" value="{author}"></form>'
                        "<footer>Oprogramowanie dostarczone przez SOKRATES-software<br>"
                        f"SOWA OPAC v. {VERSION} (2024-03-01)</footer></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
