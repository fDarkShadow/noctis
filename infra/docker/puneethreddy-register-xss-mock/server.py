#!/usr/bin/env python3
"""Mock for CVE-2025-51971 (MOCK_PRODUCT=shop) and CVE-2025-56605 (MOCK_PRODUCT=events)."""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("REGISTER_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PRODUCT = os.environ.get("MOCK_PRODUCT", "")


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

    def _alert(self, text):
        return self._send(200, "<div class='alert alert-warning'><a href='#' class='close'>&times;</a>"
                               f"<b>{text}</b></div>")

    def do_GET(self):
        path = urlsplit(self.path).path
        if PRODUCT == "shop" and path == "/index.php":
            title = "Some Other Shop" if VARIANT == "other" else "Online Shopping"
            return self._send(200, f"<html><head><title>{title}</title></head><body></body></html>")
        if PRODUCT == "events" and path == "/register.php" and VARIANT != "other":
            return self._send(200, '<form id="signup_form"><input name="full_name"><input name="college"></form>')
        return self._send(404, "Not found")

    def do_POST(self):
        path = urlsplit(self.path).path
        form = self._form()
        esc = (lambda v: v) if VULN else (lambda v: html.escape(v, quote=True))
        if PRODUCT == "shop" and path == "/register.php":
            if not re.fullmatch("[a-zA-Z ]+", form.get("f_name", "")):
                return self._alert(f"this {esc(form.get('f_name', ''))} is not valid..!")
            return self._alert("this email is not valid..!")
        if PRODUCT == "events" and path == "/backend/register.php":
            mobile = form.get("mobile", "")
            if not mobile.isdigit():
                return self._alert(f"Mobile number {esc(mobile)} is not valid")
            return self._alert("Mobile number must be 10 digit")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
