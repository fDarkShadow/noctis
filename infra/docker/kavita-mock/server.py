#!/usr/bin/env python3
"""Kavita home page and api/image/cover-upload. Modes (KAVITA_MODE): vuln, patched (rejects "..",
as 0.5.4.1), echo (every name returns the file), other (not Kavita), windows (win.ini)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
from mocklib import serve

MODE = os.environ.get("KAVITA_MODE", "patched")

NSSWITCH = "passwd:         files\nhosts:          files dns\n"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        body = body.encode()
        self.send_response(code)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/":
            title = "Portal" if MODE == "other" else "Kavita"
            return self._send(200, "<html><head><title>%s</title></head><body></body></html>" % title)
        if url.path == "/api/image/cover-upload":
            name = parse_qs(url.query).get("filename", [""])[0]
            if MODE in ("echo", "other") or (MODE == "vuln" and name == "../../../../../../etc/nsswitch.conf"):
                return self._send(200, NSSWITCH, "image/conf")
            if MODE == "windows" and name == "../../../../../../Windows/win.ini":
                return self._send(200, "; for 16-bit app support\r\n[fonts]\r\n", "image/ini")
            if MODE == "patched" and ".." in name:
                return self._send(400, "Invalid Filename", "text/plain")
            return self._send(400, "File does not exist", "text/plain")
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
