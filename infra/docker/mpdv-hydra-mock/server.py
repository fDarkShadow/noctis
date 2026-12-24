#!/usr/bin/env python3
"""MPDV HYDRA X public $SCHEMAS$ resource mock (CVE-2025-12055).

vuln      Filename is read from disk (only win.ini exists)
patched   the path is refused
catchall  any request returns win.ini (not the product)
other     unrelated server"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("MPDV_MODE", "patched")
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        name = parse_qs(url.query).get("Filename", [""])[0].lower()
        if MODE == "catchall":
            self._send(200, WININI)
        elif MODE == "other" or url.path != "/hx/resources/public/$SCHEMAS$":
            self._send(404, "Not Found")
        elif MODE == "patched":
            self._send(400, "Invalid file name")
        elif name == "c:\\windows\\win.ini":
            self._send(200, WININI)
        else:
            self._send(404, "File not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
