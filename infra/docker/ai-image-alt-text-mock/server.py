#!/usr/bin/env python3
"""Ai Image Alt Text Generator <= 1.1.5 missing authorization (CVE-2025-58207). MOCK_MODE=vuln|patched, MOCK_OTHER=1: another plugin's readme. MOCK_NO_REST=1: REST API closed."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
OTHER = os.environ.get("MOCK_OTHER") == "1"
NO_REST = os.environ.get("MOCK_NO_REST") == "1"  # REST API closed: readme fallback


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/plain; charset=utf-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not OTHER and self.path == "/wp-content/plugins/ai-image-alt-text-generator-for-wp/README.txt":
            v = "1.1.5" if VULN else "1.1.6"
            return self._send(200, "=== Ai Image Alt Text Generator for WP ===\nStable tag: %s\n" % v)
        if not OTHER and not NO_REST and self.path == "/?rest_route=/alt-text-generator/v1":
            routes = ["fetch-data", "fetch-jobs"] + (["fetch-bulk-alt-text", "delete-bulk-generating-status"] if VULN else [])
            body = ",".join('"\\/alt-text-generator\\/v1\\/%s":{"methods":["POST"]}' % r for r in routes)
            return self._send(200, '{"namespace":"alt-text-generator\\/v1","routes":{%s}}' % body, "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
