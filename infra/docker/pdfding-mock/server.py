#!/usr/bin/env python3
# Mock for CVE-2026-34376, modelled on mrmn/pdfding v1.6.0 and v1.7.0.
# PDFDING_MODE: vuln (no Content-Language, unknown share 404), patched (header, 500), other (another product).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PDFDING_MODE", "patched")
TITLE = "Other app" if MODE == "other" else "PdfDing"
LOGIN = ("<!DOCTYPE html><html><head><title>%s</title></head><body>"
         "<form method=\"post\"\n      action=\"/accountlogin/\"><input type=\"email\" name=\"login\"></form></body></html>") % TITLE


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if MODE == "patched":
            self.send_header("Content-Language", "en")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/accountlogin/":
            return self._send(200, LOGIN)
        if path.startswith("/pdf/shared/get/") and MODE == "patched":
            return self._send(500, "<h1>Server Error (500)</h1>")
        return self._send(404, "<h1>Not Found</h1>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
