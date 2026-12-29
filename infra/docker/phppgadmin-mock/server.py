#!/usr/bin/env python3
"""phpPgAdmin mock: the anonymous introduction page and its version banner."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PHPPGADMIN_MODE", "patched")  # vuln | patched | other

PAGE = """<html><head><title>phpPgAdmin</title></head><body>
<div class="topbar"><table><tr><td><span class="appname">{name}</span> <span class="version">{version}</span></tr></table></div>
<h1>{name} {version} (PHP 8.3.6)</h1></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?")[0] != "/phppgadmin/intro.php":
            self._send(404, "<html><body>Not found</body></html>")
            return
        if MODE == "other":
            self._send(200, PAGE.format(name="phpMyAdmin", version="5.2.1"))
            return
        version = "7.13.0" if MODE == "vuln" else "7.14.8"
        self._send(200, PAGE.format(name="phpPgAdmin", version=version))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
