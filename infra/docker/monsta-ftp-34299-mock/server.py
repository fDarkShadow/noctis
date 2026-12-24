#!/usr/bin/env python3
"""Monsta FTP login page. MONSTA_MODE: vuln, patched, other (unrelated page); MONSTA_VERSION overrides the version."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MONSTA_MODE", "patched")
VERSION = os.environ.get("MONSTA_VERSION") or ("2.11" if MODE == "vuln" else "2.11.3")
DIR = os.environ.get("MONSTA_DIR", "/mftp")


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
        if MODE == "other":
            self._send(200, '<html><script src="js/app-min-1.0.0.js"></script><p>Monsta FTP</p></html>')
        elif self.path == DIR + "/":
            self._send(200, '<html><head><title>Monsta FTP</title></head><body>'
                            '<script src="application/frontend/assets-%s/vendor.js"></script>'
                            '<script src="application/frontend/js/monsta-min-%s.js"></script></body></html>' % (VERSION, VERSION))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
