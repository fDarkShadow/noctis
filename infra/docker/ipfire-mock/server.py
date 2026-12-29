#!/usr/bin/env python3
"""IPFire web interface start page behind the administrator's Basic authentication (CVE-2025-50976).
IPFIRE_MODE: vuln is Core Update 197, patched is Core Update 198. IPFIRE_LANG=de translates the footer, IPFIRE_REALM names another application."""
import os
import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IPFIRE_MODE", "patched")
CORE = os.environ.get("IPFIRE_CORE", "197" if MODE == "vuln" else "198")
REALM = os.environ.get("IPFIRE_REALM", "IPFire - Restricted")
WORDS = "Core-Aktualisierung" if os.environ.get("IPFIRE_LANG") == "de" else "Core Update"
AUTH = "Basic " + base64.b64encode(b"admin:ipfire-admin-pw").decode()
PAGE = ('<!DOCTYPE html><html><head><title>ipfire.localdomain - Home</title></head><body><div id="footer">'
        '<span class="pull-right"><a href="https://www.ipfire.org/" target="_blank"><strong>IPFire.org</strong></a>'
        '</span>\n<strong>IPFire 2.29 (x86_64) - ' + WORDS + ' ' + CORE + '</strong></div></body></html>')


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

    def do_GET(self):
        if self.path != "/cgi-bin/index.cgi":
            return self._send(404, "Not found")
        if self.headers.get("Authorization") != AUTH:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="' + REALM + '"')
            self.send_header("Content-Length", "0")
            return self.end_headers()
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
