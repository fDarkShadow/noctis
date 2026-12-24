#!/usr/bin/env python3
"""Cisco AsyncOS login page mock (CVE-2025-20393).

ASYNCOS_MODE:
  vuln      Secure Email Gateway 15.0.1-030
  patched   Secure Email Gateway 15.0.5-016 (fixed build)
  sma       Secure Email and Web Manager 16.0.4-009 (vulnerable)
  other     Web Security Appliance with an old version (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PAGES = {
    "vuln": ("Cisco Email Security Virtual Appliance - Login", "15.0.1-030", "Email Security"),
    "patched": ("Cisco Email Security Virtual Appliance - Login", "15.0.5-016", "Email Security"),
    "sma": ("Cisco Content Security Management Appliance - Login", "16.0.4-009", "Management"),
    "other": ("Cisco Web Security Virtual Appliance - Login", "14.0.1-040", "Web"),
}
TITLE, VERSION, KIND = PAGES[os.environ.get("ASYNCOS_MODE", "patched")]
PAGE = (f"<html><head><title>{TITLE}</title></head><body>"
        f"<p class=\"text_login_version\">Version: {VERSION} for {KIND}</p></body></html>")


class Handler(BaseHTTPRequestHandler):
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
        if urlsplit(self.path).path == "/login":
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
