#!/usr/bin/env python3
"""PeproDev Ultimate Profile Solutions: readme.txt, the /login/ form token and change_user_meta. PEPRO_NOFORM=1 has no form page."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
OTHER = os.environ.get("MOCK_OTHER", "") == "1"  # another product: nothing may be reported

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

NOFORM = os.environ.get("PEPRO_NOFORM", "") == "1"
NONCE = "0a1b2c3d4e"

class Peprodev(Handler):
    def do_GET(self):
        if self.path == "/wp-content/plugins/peprodev-ups/readme.txt":
            name = "Another Plugin" if OTHER else "PeproDev Ultimate Profile Solutions"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "7.5.2" if VULN else "8.0.0"), "text/plain")
        if self.path == "/login/" and not NOFORM:
            return self._send(200, '<link href="/wp-content/plugins/peprodev-ups/login/assets/main-form.css">'
                '<script>var userProfileL10n = {"user_id":"0","nonce":"ffffffffff"};</script>'
                '<div class="login-form-container" data-nonce="%s">' % NONCE)
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        form = dict(p.split("=", 1) for p in data.split("&") if "=" in p)
        if self.path != "/wp-admin/admin-ajax.php" or form.get("action") != "pepro_reglogin":
            return self._send(400, "0")
        if form.get("nonce") != NONCE:
            return self._send(200, '{"success":false,"data":{"msg":"Unauthorized Access!","err":"nonce2"}}', "application/json")
        if not VULN:
            return self._send(200, '{"success":false,"data":{"msg":"You do not have sufficient permissions to perform this action."}}', "application/json")
        # a numeric user id would write rows: the test must never send one
        if form.get("order") != "change_user_meta" or form.get("lparam", "").isdigit():
            return self._send(200, '{"success":false,"data":{"msg":"An unknown error occured."}}', "application/json")
        self._send(200, '{"success":true,"data":{"msg":"User details successfully changed."}}', "application/json")

if __name__ == "__main__":
    serve(Peprodev, HTTPServer)
