#!/usr/bin/env python3
"""Satisfaction Reports from Help Scout webhook mock (CVE-2024-51778).

vuln: webhook.php prints the query like print_r(), unescaped. patched: the same, HTML-escaped.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

VULN = os.environ.get("HELPSCOUT_MODE", "patched") == "vuln"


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

    def do_GET(self):
        url = urlsplit(self.path)
        base = "/wp-content/plugins/happiness-reports-for-help-scout/"
        if url.path == base + "readme.txt":
            version = os.environ.get("HELPSCOUT_VERSION") or ("2.0.3" if VULN else "2.0.4")
            return self._send(200, f"=== Satisfaction Reports from Help Scout ===\nContributors: noctis\nStable tag: {version}\n", "text/plain")
        if url.path == base + "webhook.php":
            rows = "".join(f"    [{k}] => {v if VULN else html.escape(v)}\n" for k, v in parse_qsl(url.query))
            return self._send(200, f"Array\n(\n{rows})\n")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
