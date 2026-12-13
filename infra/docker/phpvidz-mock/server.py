#!/usr/bin/env python3
"""PHPvidz mock (under /phpvidz only).

PHPVIDZ_MODE: vuln (includes/init.inc served as text) |
patched (includes/ is forbidden) |
blanket (honeypot: every path returns the PHPvidz page with the define)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PHPVIDZ_MODE", "patched")
INDEX = "<html><head><title>video</title></head><body><h1>>PHPvidz<</h1></body></html>"
INIT = "<?php\ndefine ('ADMINPASSWORD', 'secret');\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.14"
    sys_version = ""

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
        if MODE == "blanket":
            return self._send(200, INDEX + INIT)
        if path == "/phpvidz/index.php":
            return self._send(200, INDEX)
        if path == "/phpvidz/includes/init.inc":
            if MODE == "vuln":
                return self._send(200, INIT, "text/plain")
            return self._send(403, "Forbidden")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
