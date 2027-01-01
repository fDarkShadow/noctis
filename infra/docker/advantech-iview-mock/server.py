#!/usr/bin/env python3
"""Mock for the Advantech iView version checks (CVE-2025-41442, -53397, -53519)."""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("IVIEW_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}

    def do_GET(self):
        if urlsplit(self.path).path == "/iView3/":
            title = "Other Console" if VARIANT == "other" else "iView"
            return self._send(200, f"<html><head><title>{title}</title></head><body></body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if (urlsplit(self.path).path == "/iView3/MenuServlet"
                and form.get("page_action_type") == "getMenuFragment" and form.get("page") == "version.frag"):
            build = "0005.6900" if VULN else "0005.7057"
            return self._send(200, f'<div><input type="text" value="Version 5.7 (Build {build})" readonly></div>')
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
