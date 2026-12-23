#!/usr/bin/env python3
"""phpMyFAQ home page mock (CVE-2026-130371).

PMF_REINSTALL_MODE
  vuln      announces 4.1.11
  patched   announces 4.1.12
  rc1       announces 4.2.0-RC.1
  rc2       announces 4.2.0-RC.2
  old       announces 3.2.10 (installer not affected)
  fresh     not installed: the home page redirects to /setup/, which announces 4.1.11
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PMF_REINSTALL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        version = {"vuln": "4.1.11", "rc1": "4.2.0-RC.1", "rc2": "4.2.0-RC.2", "old": "3.2.10"}.get(MODE, "4.1.12")
        meta = f'<meta content="phpMyFAQ {version}" name="application-name">'
        if MODE == "fresh" and self.path.startswith("/setup/"):
            self._send(200, '<meta content="phpMyFAQ 4.1.11" name="application-name">', "text/html")
        elif MODE == "fresh" and self.path == "/index.php":
            self.send_response(302)
            self.send_header("Location", "/setup/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/index.php":
            self._send(200, f"<!DOCTYPE html><html><head>{meta}</head><body>FAQ</body></html>", "text/html")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
