#!/usr/bin/env python3
"""Live Access Server input filter (CVE-2025-62193), replies as observed from the real filter.

LAS_MODE     vuln | patched
LAS_VARIANT  "" | silent (error pages carry no message) | waf (expressions blocked with 403)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LAS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LAS_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def error(self, message, code=404):
        if VARIANT == "silent":
            message = ""
        self._send(code, "<html><body><h1>HTTP Status %d</h1><p><b>Message</b> %s</p></body></html>" % (code, message))

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if not u.path.startswith("/las/"):
            return self.error("Not found")
        if "debug" in q and q["debug"][0] not in ("true", "false"):
            return self.error("Request contains an illegal boolean query parameter value.")
        if "<expression>" in q.get("xml", [""])[0]:
            if VARIANT == "waf":
                return self.error("Forbidden", 403)
            if not VULN:
                return self.error("Ferret expressions are no longer allowed.")
        self.error("The requested resource is not available")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
