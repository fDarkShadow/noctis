#!/usr/bin/env python3
"""Lantronix device web interface mock (no CVE).

LTXDET_MODE
  vuln       200 "Lantronix Web Manager" home page; /summary.html (version) and /navigation.html (type)
  wm         200 "Lantronix WEB-Manager" home page (second marker)
  auth       403 page titled "Lantronix - Authentication for ..."
  patched    404 everywhere
  echo       the Web Manager home page on every path (control must suppress it)
  partial    200 home page without any marker (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LTXDET_MODE", "patched")
HOME = "<html><head><title>Lantronix Web Manager</title></head><body>Loading</body></html>"
HOME_WM = "<html><head><title>Lantronix WEB-Manager</title></head><body>Loading</body></html>"
AUTH = "<html><head><TITLE>Lantronix - Authentication for UDS1100</TITLE></head><body>Forbidden</body></html>"
NONE = "<html><head><title>Welcome</title></head><body>Hello</body></html>"
SUMMARY = "<html><body><b>SERVER CONFIGURATION:</b> Version V6.1.0.7 (Lantronix)</body></html>"
NAV = "<html><head><TITLE>Lantronix ThinWeb Manager</TITLE></head><body><font><b>UDS1100</b></font><br><br></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Lantronix"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, HOME)
        if path == "/":
            if MODE == "vuln":
                return self._send(200, HOME)
            if MODE == "wm":
                return self._send(200, HOME_WM)
            if MODE == "auth":
                return self._send(403, AUTH)
            if MODE == "partial":
                return self._send(200, NONE)
        if MODE == "vuln" and path == "/summary.html":
            return self._send(200, SUMMARY)
        if MODE == "vuln" and path == "/navigation.html":
            return self._send(200, NAV)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
