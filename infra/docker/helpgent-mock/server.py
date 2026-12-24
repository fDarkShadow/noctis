#!/usr/bin/env python3
"""HelpGent readme. HELPGENT_MODE: vuln | patched | other | fixed317 | bom"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("HELPGENT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/wp-content/plugins/helpgent/readme.txt":
            return self._send(404, "Not found")
        name = "Another Plugin" if MODE == "other" else "HelpGent \u2013 Video Funnels and Conversational Forms for WordPress"
        version = {"patched": "3.1.6", "fixed317": "3.1.7"}.get(MODE, "3.1.5")
        self._send(200, ("\ufeff" if MODE == "bom" else "") + "=== %s ===\nContributors: wpwax\nStable tag: %s\n" % (name, version), "text/plain; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
