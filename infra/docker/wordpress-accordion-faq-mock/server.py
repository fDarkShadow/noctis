#!/usr/bin/env python3
"""WordPress with PressApps Accordion FAQ (CVE-2025-52759). AF_MODE: vuln (2.2.1 in the readme), assets (no readme, ?ver= 2.2.0), patched (a later 2.3.0), libs (only library versions), other (another accordion plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("AF_MODE", "patched")
README = "/wp-content/plugins/pressapps-accordion-faq/readme.txt"

A = "/wp-content/plugins/pressapps-accordion-faq/assets/"
CORE = '<meta name="generator" content="WordPress 6.4.2" /><script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == README and MODE in ("vuln", "patched"):
            version = "2.3.0" if MODE == "patched" else "2.2.1"
            return self._send(200, f"=== Accordion FAQ ===\nContributors: pressapps\nStable tag: {version}\n", "text/plain")
        if path == "/":
            libs = f'<script src="{A}js/js.cookie.min.js?ver=2.1.4"></script><link href="{A}css/font-awesome.min.css?ver=2.1.0">'
            own = f'<link href="{A}css/paaf-public.css?ver=2.2.0"><script src="{A}js/paaf-public.js?ver=2.2.0"></script>'
            if MODE == "assets":
                return self._send(200, CORE + libs + own)
            if MODE == "libs":
                return self._send(200, CORE + libs + f'<link href="{A}css/paaf-public.css?ver=6.4.2">')
            return self._send(200, CORE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
