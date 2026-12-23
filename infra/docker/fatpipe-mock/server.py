#!/usr/bin/env python3
"""Mock of the FatPipe login page (CVE-2026-90822).

FATPIPE_MODE: vuln (firmware 10.1.2r60p100), patched (supported firmware),
other (another appliance printing the same version string)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FATPIPE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != "/fpui/jsp/login.jsp":
            return self._send(404, "Not found")
        name = "Acme Router" if MODE == "other" else "FatPipe Networks"
        version = "10.2.2r44p1" if MODE == "patched" else "10.1.2r60p100"
        self._send(200, "<html><head><title>%s</title></head><body>\n<h5>%s</h5>\n</body></html>" % (name, version))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
