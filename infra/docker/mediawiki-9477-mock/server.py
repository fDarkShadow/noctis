#!/usr/bin/env python3
"""MediaWiki Listings extension mock — CVE-2014-9477.

MEDIAWIKI_MODE: vuln lists Listings 1.1.0 on Special:Version; patched lists 1.2.0.
MediaWiki is served under /w.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("MEDIAWIKI_MODE", "patched") == "vuln"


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
        if self.path == "/w/index.php/Special:Version":
            return self._send(
                200,
                '<html><body><table><tr><td><a href="https://www.mediawiki.org/wiki/Extension:Listings" '
                'class="external text">Listings</a></td><td>%s</td></tr></table></body></html>' % ("1.1.0" if VULN_MODE else "1.2.0"),
            )
        self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
