#!/usr/bin/env python3
"""WordPress + Cost Calculator Builder PRO mock for CVE-2024-11939 (version test).
CCB_MODE: vuln (readme 3.2.15) | patched (3.2.16) | asset (no readme, 3.2.15 asset) | libs (only library assets) | other."""
import json
import os
import time
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("CCB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        base = "/wp-content/plugins/cost-calculator-builder-pro/"
        if url.path == base + "readme.txt" and MODE in ("vuln", "patched"):
            v = "3.2.15" if MODE == "vuln" else "3.2.16"
            return self._send(200, "=== Cost Calculator Builder PRO ===\nStable tag: %s\n" % v, "text/plain")
        if url.path != "/":
            return self._send(404, "Not found")
        tags = ""
        if MODE == "asset":
            tags = '<script src="%sassets/js/vue.min.js?ver=3.4.0"></script><script src="%sassets/js/app.js?ver=3.2.15"></script>' % (base, base)
        elif MODE == "libs":
            tags = '<script src="%sassets/js/vue.min.js?ver=3.2.0"></script><script src="%slibs/jspdf/jspdf.js?ver=3.0.1"></script>' % (base, base)
        self._send(200, "<html><head>%s</head></html>" % tags)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443
