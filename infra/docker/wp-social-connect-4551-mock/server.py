#!/usr/bin/env python3
"""Social Connect diagnostics/test.php XSS mock (CVE-2014-4551).

SOCIALCONN4551_MODE: vuln (testing printed unencoded) | patched (HTML-encoded) | echo (honeypot: every path
prints the plugin name and every query value unencoded, so the witness request is what rejects it)
SOCIALCONN4551_BASE: WordPress base path, default "" (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SOCIALCONN4551_MODE", "patched")
BASE = os.environ.get("SOCIALCONN4551_BASE", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/social-connect"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>=== Social Connect ===\n>Social Connect Diagnostics<: %s</body></html>" % " ".join(params.values()))
        elif parts.path == PLUGIN + "/readme.txt":
            self._send(200, "=== Social Connect ===\nContributors: x\nStable tag: 1.0\n")
        elif parts.path == PLUGIN + "/diagnostics/test.php":
            vals = [params.get(k, "") for k in ("testing",)]
            if MODE != "vuln":
                vals = [html.escape(v) for v in vals]
            self._send(200, "<html><body><h1>>Social Connect Diagnostics<</h1><ul>%s</ul></body></html>"
                       % "".join("<li>%s</li>" % v for v in vals))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
