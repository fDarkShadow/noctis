#!/usr/bin/env python3
"""Joomla site with Regular Labs Sourcerer.

SOURCERER_MODE: vuln (executes a {source} multiplication echoed in the login form, version 13.1.1), patched (version 16.0.0,
block removed), partial (15.0.0: block removed, only the version tells), absent (plain reflecting page, no Sourcerer).
"""
import os
import re
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SOURCERER_MODE", "patched")
VERSIONS = {"vuln": "13.1.1", "patched": "16.0.0", "partial": "15.0.0"}
BLOCK = re.compile(r"\{source\}<\?=(\d+)\*(\d+)\?>\{/source\}")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/administrator/manifests/packages/pkg_sourcerer.xml" and MODE in VERSIONS:
            self._send(200, '<?xml version="1.0"?>\n<extension type="package">\n  <packagename>sourcerer</packagename>\n'
                            f'  <name>PKG_SOURCERER</name>\n  <version>{VERSIONS[MODE]}</version>\n</extension>\n', "text/xml")
        elif url.path == "/":
            value = parse_qs(url.query).get("noctis", [""])[0]
            if MODE == "vuln":
                value = BLOCK.sub(lambda m: str(int(m[1]) * int(m[2])), value)
            elif MODE in VERSIONS:
                value = BLOCK.sub("", value)
            else:
                value = escape(value)
            self._send(200, '<html><head><meta name="generator" content="Joomla! - Open Source Content Management">'
                            f'</head><body><form class="mod-login" action="/index.php?noctis={value}" method="post"></form></body></html>')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
