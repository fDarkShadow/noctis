#!/usr/bin/env python3
"""wordpress-issuu-panel mock. ISSUU_MODE: vuln (includes through abspath), readme (old readme, script gone), patched (1.6.6), echo."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("ISSUU_MODE", "patched")
WP_LOAD = (b"<?php\n/**\n * Bootstrap file for setting the ABSPATH constant\n * and loading the wp-config.php file.\n"
           b" */\ndefine( 'ABSPATH', __DIR__ . '/' );\n")
BASE = "/wp-content/plugins/issuu-panel/"
SCRIPT = BASE + "menu/documento/requests/ajax-docs.php"
# vuln: script includes; readme: old release with the script unreachable; patched: 1.6.6; echo: same base64 for all
VERSIONS = {"vuln": "1.6", "readme": "1.4.4.3", "patched": "1.6.6", "echo": "1.6.6"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        abspath = (parse_qs(u.query).get("abspath") or [""])[0]
        if u.path == BASE + "readme.txt":
            return self._send(200, ("=== Issuu Panel ===\nContributors: pedromjava\nStable tag: %s\n"
                                    % VERSIONS[MODE]).encode(), "text/plain")
        if u.path == SCRIPT and MODE == "echo":
            return self._send(200, base64.b64encode(WP_LOAD))
        if u.path == SCRIPT and MODE == "vuln":
            if abspath.endswith("resource=../../../../../.."):
                return self._send(200, base64.b64encode(WP_LOAD) + b"\nFatal error: Class not found")
            return self._send(200, b"Fatal error: require(): Failed opening required")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
