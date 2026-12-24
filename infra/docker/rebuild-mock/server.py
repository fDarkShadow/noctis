#!/usr/bin/env python3
"""REBUILD login page with its X-RB-Server header (CVE-2025-50900).

REBUILD_MODE vuln = build 4.0.4, patched = build 4.0.5; REBUILD_BUILD overrides ("none" = another product). REBUILD_BYPASS=1 lets a doubly
encoded /error suffix through the login filter.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("REBUILD_MODE", "patched") == "vuln"
BUILD = os.environ.get("REBUILD_BUILD") or ("4000410" if VULN else "4000512")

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
        hdr = [] if BUILD == "none" else [("X-RB-Server", "zVZubOr03p8BJv2m4M7kETCmoXNpisLlt0MkJWNY/" + BUILD)]
        if self.path.split("?")[0] == "/user/login":
            self._send(200, "<html><title>Login</title></html>", headers=hdr)
        elif self.path == "/admin/metadata/classification/noctis%252Ferror" and os.environ.get("REBUILD_BYPASS"):
            self._send(200, '<div class="error-description">Invaild id character: noctis%2Ferror</div>', headers=hdr)
        elif self.path.startswith("/admin/"):
            self._send(302, "", headers=hdr + [("Location", "/user/login?nexturl=x")])
        else:
            self._send(404, "Not found", headers=hdr)

if __name__ == "__main__":
    serve(Handler, HTTPServer)
