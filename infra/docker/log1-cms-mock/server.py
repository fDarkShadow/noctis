#!/usr/bin/env python3
"""Log1 CMS mock — CVE-2011-4825 (fingerprint only; nothing is ever written).

LOG1_MODE: vuln  -> front page names Log1 CMS under /cms, ajaxfilemanager handler answers 200.
           patched -> same front page, handler removed (404).
           generic -> not Log1 (generic page) but handler path answers 200 (must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LOG1_MODE", "patched")
HANDLER = "/admin/libraries/ajaxfilemanager/ajax_create_folder.php"
HOME = "<html><head><title>Blog</title></head><body><p>Powered by Log1 CMS</p></body></html>"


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
        p = urlsplit(self.path).path
        if p == "/cms/index.php" and MODE in ("vuln", "patched"):
            self._send(200, HOME)
        elif p == "/cms" + HANDLER and MODE in ("vuln", "generic"):
            self._send(200, "{}", "application/json")
        elif p == HANDLER and MODE == "generic":
            self._send(200, "{}", "application/json")
        elif p == "/index.php" and MODE == "generic":
            self._send(200, "<html><body>Hello</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._send(405, "Method not allowed")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
