#!/usr/bin/env python3
"""Jalios JPlatform API documentation mock (CVE-2025-0942).

vuln announces JCMS 10.0.5, patched 10.0.6. LOT_VARIANT: context (served under /jcms), other (another product's
javadoc on the same path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")


def route(path, query):
    prefix = "/jcms" if VARIANT == "context" else ""
    if path == prefix + "/docs/javadoc/index.html":
        ver = "10.0.5" if VULN else "10.0.6"
        if VARIANT == "other":
            return 200, "<html><title>Overview (Acme API)</title><h1>Acme 10.0.5 API</h1></html>", "text/html"
        return 200, ('<html><head><title>Overview (JCMS API)</title></head><body><h1 class="title">JCMS %s API</h1>'
                     '<div>This document is the API specification for Jalios JPlatform 10.0</div></body></html>') % ver, "text/html"
    return 404, "Not found", "text/html"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        code, body, ct = route(url.path, {k: v[0] for k, v in parse_qs(url.query).items()})
        self._send(code, body, ct)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
