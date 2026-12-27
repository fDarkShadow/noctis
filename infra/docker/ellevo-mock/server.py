#!/usr/bin/env python3
"""Ellevo front end (CVE-2024-46655).

ELLEVO_MODE  vuln     the page of a missing path prints the User-Agent header as is
             patched  the header is HTML encoded
             other    another product with the same error page
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ELLEVO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):

        product = "Other desk" if MODE == "other" else "Ellevo"
        if self.path == "/":
            return self._send(200, "<html><head><title>%s</title></head><body>Sign in</body></html>" % product)
        agent = self.headers.get("User-Agent", "")
        if MODE == "patched":
            agent = html.escape(agent)
        self._send(404, "<html><head><title>Error</title></head><body>Page not found. Browser: %s</body></html>" % agent)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
