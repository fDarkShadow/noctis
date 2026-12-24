#!/usr/bin/env python3
"""Sapido router home page naming its model (CVE-2025-6560).

SAPIDO_MODE vuln = listed model, patched = unlisted product. SAPIDO_VARIANT "realm" = model in the Basic
realm, "article" = a web page that only mentions a listed model in its title.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("SAPIDO_MODE", "patched") == "vuln"
VARIANT = os.environ.get("SAPIDO_VARIANT", "")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        model = "BR270n" if VULN else "RB-1732"
        if VARIANT == "article":
            self._send(200, "<html><title>Sapido BR270n review</title><p>A router test.</p><form><input type=password></form></html>")
        elif VARIANT == "realm":
            self._send(401, "Unauthorized", headers=[("WWW-Authenticate", 'Basic realm="%s"' % model)])
        elif self.path == "/":
            self._send(200, "<html><title>SAPIDO %s</title><form><input type=password></form></html>" % model)
        else:
            self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
