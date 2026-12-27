#!/usr/bin/env python3
"""Mock of a WordPress site for CVE-2024-13377: vuln, patched or other (no plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
DIR = os.environ.get("MOCK_DIR", "")
VERSION = "2.9.2" if MODE == "patched" else "2.9.1.3"
ROUTES = {
    DIR + "/": ("""<html><head><script src="/wp-content/plugins/gravityforms/js/gravityforms.min.js?ver=%s"></script></head><body></body></html>""" % VERSION, "text/html"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE != "other" and path in ROUTES:
            self._send(200, *ROUTES[path])
        elif path == DIR + "/":
            self._send(200, "<html><body>Welcome</body></html>", "text/html")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
