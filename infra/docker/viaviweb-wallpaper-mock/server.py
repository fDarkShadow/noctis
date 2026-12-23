#!/usr/bin/env python3
"""VIAVIWEB Wallpaper Admin mock (CVE-2022-50893): session_check.php prints a redirect, the vulnerable
page goes on and prints the upload form; the patched one exits."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("WALLPAPER_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        redirect = "<script language=javascript type=text/javascript>document.location='index.php';</script>"
        if u.path == "/hd_wallpaper/add_gallery_image.php":
            if not VULN:
                return self._send(200, redirect)
            return self._send(200, redirect + "<html><head><title>Wallpaper Admin</title></head><body><form>"
                                   "<select name=\"category_id\"></select><input type=\"file\" name=\"image[]\">"
                                   "</form></body></html>")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
