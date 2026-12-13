#!/usr/bin/env python3
"""Web application installer mock. INST_MODE: vuln (the paths listed in INST_PATHS answer an installer page) | patched
(404) | echo (every path answers an installer-like page -> the absent-file control suppresses it).
INST_PATHS: comma separated request paths (default /install.php,/setup.php,/contao/install.php)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("INST_MODE", "patched")
PATHS = os.environ.get("INST_PATHS", "/install.php,/setup.php,/contao/install.php").split(",")
PAGES = {
    "/install.php": "<html><head><title>Moodle Install</title></head><body>Welcome</body></html>",
    "/setup.php": "<html><head><title>Installation</title></head><body>Check of pre-requisites</body></html>",
    "/contao/install.php": "<html><body>GNU GENERAL PUBLIC LICENSE ... enter a password to prevent</body></html>",
    "/cb_install/": "<html><head><title>ClipBucket 2.8 Installer</title></head></html>",
    "/index.php": "<html><head><title>LimeSurvey installer</title></head></html>",
}
GENERIC = "<html><head><title>Installation</title></head><body>Check of pre-requisites</body></html>"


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
        if MODE == "echo":
            return self._send(200, GENERIC)
        if MODE == "vuln" and self.path in PATHS and self.path in PAGES:
            return self._send(200, PAGES[self.path])
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
