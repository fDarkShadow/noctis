#!/usr/bin/env python3
"""AIT-DSN SLE interface manager (CVE-2026-60113): vuln, patched (authentication in front), other (400 everywhere)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("AIT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "other":
            self._send(400, "")
        elif MODE == "patched":
            self._send(401, "Authentication required")
        elif u.path in ("/upload/raf", "/upload/rcf", "/upload/cltu"):
            self._send(400, "")
        elif u.path.startswith("/upload/") and u.path.count("/") == 2:
            url = "http://%s%s" % (self.headers.get("Host", ""), u.path)
            self._send(500, "<html><head><title>Error: 500 Internal Server Error</title></head><body><h1>Error: 500 Internal Server Error</h1>"
                            "<p>Sorry, the requested URL <tt>&#039;%s&#039;</tt> caused an error:</p><pre>Internal Server Error</pre></body></html>" % url)
        else:
            self._send(404, "<h1>Error: 404 Not Found</h1>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
