#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# vuln: 1.3.9.5; patched: 1.3.9.6 (the action is gone); version: affected release whose script is blocked;
# catchall: every URL answers a URL ending in two slashes; echo: repeats the request; other: another product.
MODE = os.environ.get("WPSHOP_MODE", "patched")
VERSION = "1.3.9.6" if MODE == "patched" else "1.3.9.5"
PREFIX = os.environ.get("WPSHOP_PREFIX", "")
FOLDER = "http://127.0.0.1/wp-content/uploads//"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, form):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, FOLDER)
        if MODE == "echo":
            return self._send(200, "%s %s" % (self.path, form))
        if MODE == "other":
            return self._send(404, "Not found")
        if url.path == PREFIX + "/wp-content/plugins/wpshop/readme.txt" and not os.environ.get("WPSHOP_NO_README"):
            return self._send(200, "=== Wpshop - eCommerce===\nStable tag: %s\n" % VERSION, "text/plain")
        if url.path == PREFIX + "/wp-content/plugins/wpshop/includes/ajax.php":
            if MODE == "version":
                return self._send(403, "Forbidden")
            upload = MODE == "vuln" and form.get("elementCode") == ["ajaxUpload"]
            return self._send(200, FOLDER if upload else "")
        self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
