#!/usr/bin/env python3
"""Geo Mashup CVE-2026-4060 mock: map page whose sort value reaches ORDER BY."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("GEO_MODE", "patched") == "vuln"
# "1": vulnerable release on which the injection never delays (no data to sort), to exercise the version fallback.
BLIND = os.environ.get("GEO_BLIND", "") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _sleep(self, value):
        m = re.search(r"SLEEP\((\d+)\)", value)
        if VULN and not BLIND and m:
            time.sleep(min(int(m.group(1)), 10))

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/geo-mashup/readme.txt":
            tag = "1.13.18" if VULN else "1.13.19"
            return self._send(200, "=== Geo Mashup ===\nStable tag: %s\n" % tag, "text/plain")
        q = parse_qs(url.query)
        if url.path == "/" and q.get("geo_mashup_content") == ["render-map"]:
            self._sleep(q.get("sort", [""])[0])
            return self._send(500, "WordPress transients may not be working.")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
