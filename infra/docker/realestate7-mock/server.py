#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("REALESTATE7_MODE", "patched")
VERSION = os.environ.get("REALESTATE7_VERSION", "3.5.9" if MODE == "vuln" else "3.6.0")
BASE = os.environ.get("REALESTATE7_BASE", "")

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
        if self.path != BASE + "/wp-content/themes/realestate-7/style.css":
            return self._send(404, "Not found")
        name = "Other Estate" if MODE == "other" else "WP Pro Real Estate 7"
        self._send(200, "/*\nTheme Name: %s\nAuthor: Contempo\nVersion: %s\n*/\n" % (name, VERSION), "text/css")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
