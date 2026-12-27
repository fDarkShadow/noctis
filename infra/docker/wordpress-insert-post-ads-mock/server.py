#!/usr/bin/env python3
"""Insert Post Ads readme: vuln announces 1.3.2, patched 1.3.3; MOCK_MODE=other serves another plugin's readme."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/insert-post-ads/readme.txt":
            if MODE == "other":
                return self._send(200, "=== Insert Post Ad Units ===\nStable tag: 1.0.0\n")
            tag = "1.3.2" if MODE == "vuln" else "1.3.3"
            return self._send(200, "=== Insert Post Ads ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n" % (tag, tag))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
