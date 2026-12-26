#!/usr/bin/env python3
# WordPress + miniOrange Malware Scanner / WAF mock (CVE-2024-2172).
# MINIORANGE_MODE: vuln, patched, readme (active probe blocked, old readme), echo (form on every page), other.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MINIORANGE_MODE", "patched")
USER = "siteadmin"
FORM = ('<html><body><div class="mo-modal-backdrop"><b>Strong Password Recommended</b>'
        '<div class="modal_err_message" id="error_message">Both Passwords do not match.</div>'
        'A new security system has been enabled for you.</div></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, FORM)
        if MODE == "other":
            return self._send(404, "Not found")
        if self.path == "/?rest_route=/wp/v2/users":
            return self._send(200, '[{"id":1,"slug":"%s","avatar_urls":{}}]' % USER, "application/json")
        if self.path == "/wp-content/plugins/miniorange-malware-protection/readme.txt":
            version = "4.7.4" if MODE == "patched" else "4.7.2"
            return self._send(200, "=== Malware Scanner ===\nContributors: miniorange\nStable tag: %s\n" % version, "text/plain")
        if self.path == "/":
            return self._send(200, "<html><title>Blog</title></html>")
        self._send(404, "Not found")

    def do_POST(self):
        data = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1"))
        form = data.get("option") == ["mo_wpns_change_password"] and data.get("username") == [USER]
        if MODE == "echo" or (MODE == "vuln" and form and data.get("new_password") != data.get("confirm_password")):
            return self._send(200, FORM)
        if MODE == "other":
            return self._send(404, "Not found")
        self._send(200, "<html><title>Blog</title></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
