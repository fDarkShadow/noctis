#!/usr/bin/env python3
"""Budibase application service mock: vuln 3.30.6, patched 3.33.4, other = another product serving /version."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BUDIBASE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/builder":
            title = "Other App" if MODE == "other" else "Budibase"
            self._send(200, "<!doctype html><html><head><title>%s</title></head></html>" % title, "text/html")
        elif self.path == "/version":
            self._send(200, os.environ.get("BUDIBASE_VERSION") or ("3.33.4" if MODE == "patched" else "3.30.6"))
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
