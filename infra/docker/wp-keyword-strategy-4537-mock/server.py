#!/usr/bin/env python3
"""Keyword Strategy Internal Links inpage.tpl.php XSS mock (CVE-2014-4537).

KWSTRAT4537_MODE: vuln (sort/search/dir printed unencoded) | patched (HTML-encoded) | echo (honeypot: every path
prints the plugin name and every query value unencoded, so the witness request is what rejects it)
KWSTRAT4537_BASE: WordPress base path, default "" (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("KWSTRAT4537_MODE", "patched")
BASE = os.environ.get("KWSTRAT4537_BASE", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/keyword-strategy-internal-links"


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
            self._send(200, "<html><body>=== Keyword Strategy Internal Links ===\n>Keyword Strategy<: %s</body></html>" % " ".join(params.values()))
        elif parts.path == PLUGIN + "/readme.txt":
            self._send(200, "=== Keyword Strategy Internal Links ===\nContributors: kws\nStable tag: 2.0\n")
        elif parts.path == PLUGIN + "/inpage.tpl.php":
            vals = [params.get(k, "") for k in ("sort", "search", "dir")]
            if MODE != "vuln":
                vals = [html.escape(v) for v in vals]
            self._send(200, "<html><body><h1>>Keyword Strategy<</h1><ul>%s</ul></body></html>"
                       % "".join("<li>%s</li>" % v for v in vals))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
