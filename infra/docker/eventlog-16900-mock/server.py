#!/usr/bin/env python3
"""ManageEngine EventLog Analyzer login page (CVE-2026-16900).

MODE: vuln | patched. VARIANT: "" | log360 (5xxx build line) | other
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("ELA_MODE", "patched") == "vuln"
VARIANT = os.environ.get("ELA_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        build = "13070" if VULN else "13071"
        if VARIANT == "log360":
            build = "5570"
        name = "Another Console" if VARIANT == "other" else "ManageEngine EventLog Analyzer"
        if self.path != "/":
            return self._send(404, "Not found")
        self._send(200, f"<html><head><title>{name}</title></head><body><form name=\"loginForm\" action=\"j_security_check\"></form>"
                        f"<script src=\"/javascript/elascript.js?v={build}\"></script><script>var currentbuildNumber = '{build}';</script></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
