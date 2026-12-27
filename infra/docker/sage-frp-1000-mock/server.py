#!/usr/bin/env python3
"""Sage FRP 1000 /compta/server/sdata/$system (CVE-2024-48648).

SAGE_MODE  vuln     7.0.0: the query string is printed as received
           patched  the query string is HTML encoded
           other    another web server echoing the query string
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SAGE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Apache" if MODE == "other" else "Sage1000/7.0.0.0 du 20-04-2015 - 32 bits"

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):

        path, _, query = self.path.partition("?")
        if path != "/compta/server/sdata/$system":
            return self._send(404, "Not found", "text/plain")
        if MODE == "patched":
            query = html.escape(query)
        self._send(200, "<html><body>Unknown request %s</body></html>" % query)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
