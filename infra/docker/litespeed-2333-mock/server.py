#!/usr/bin/env python3
"""Mock of LiteSpeed Web Server 4.0.x < 4.0.15 (CVE-2010-2333).

Vuln mode: /<page>.php%00.txt returns the PHP source as text/plain.
Patched mode: the same request is rejected (404); the normal page is rendered in both modes.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("LITESPEED_MODE", "patched") == "vuln"
SOURCE = "<?php\n$db_pass = 'noctis';\necho '<html><title>Welcome</title></html>';\n?>\n"
RENDERED = "<html><title>Welcome</title></html>"
PAGES = ("/index.php",)


class Handler(BaseHTTPRequestHandler):
    server_version = "LiteSpeed"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline.split(" ")[1].split("?")[0]
        if VULN_MODE and raw.endswith("%00.txt") and raw[:-7] in PAGES:
            self._send(200, SOURCE, "text/plain")
        elif raw in PAGES:
            self._send(200, RENDERED)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
