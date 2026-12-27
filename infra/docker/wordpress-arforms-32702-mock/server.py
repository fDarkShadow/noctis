#!/usr/bin/env python3
"""Mock of a WordPress site with ARForms. MOCK_MODE: vuln, patched, other (another product), assets (no readme), libs (only bundled library versions)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
VERSION = "6.4.1" if MODE == "patched" else "6.4"
README = "=== ARForms - Exclusive WordPress Form Builder ===\nContributors: x\nStable tag: " + VERSION + "\n\n== Changelog ==\n\n= " + VERSION + " =\n* Changes\n"
if MODE == "other":
    README = "=== Another Plugin ===\nStable tag: 1.0.0\n"
READMES = {'/wp-content/plugins/arforms/readme.txt'}
BASE = "/wp-content/plugins/arforms"
HOME = '<html><head><meta name="generator" content="WordPress 6.4.3"/>'
if MODE == "libs":
    HOME += '<script src="%s/js/tipso.min.js?ver=1.0.1"></script><script src="%s/js/arf_nover.js?ver=6.4.3"></script>' % (BASE, BASE)
else:
    HOME += '<link href="%s/css/arf_front.css?ver=%s"/><script src="%s/js/arforms.js?ver=%s"></script>' % (BASE, VERSION, BASE, VERSION)
HOME += "</head></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/" and MODE in ("assets", "libs"):
            self._send(200, HOME, "text/html")
        elif self.path in READMES and MODE not in ("assets", "libs"):
            self._send(200, README)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
