#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
from mocklib import serve

VULN_MODE = os.environ.get("IVANTI_VTM_MODE", "patched") == "vuln"

# Wizard result pages, modelled on what the Metasploit ivanti_vtm_admin module
# parses: <title>2</title> after a user is created, <title>0</title> plus an
# "ERROR: ..." line when the form is rejected.
WIZARD_OK = (b'<html><head><title>2</title></head><body class="wizardtitletext">'
             b'Ivanti vTM - User created</body></html>')
WIZARD_BAD_NAME = (b'<html><head><title>0</title></head><body class="wizardtitletext">'
                   b'ERROR: Username must contain only: letters, numbers, underscores (_), '
                   b'and hyphens (-).</body></html>')
WIZARD_BAD_PW = (b'<html><head><title>0</title></head><body class="wizardtitletext">'
                 b'ERROR: Passwords do not match.</body></html>')
VALID_NAME = re.compile(r"^[A-Za-z0-9_-]+$")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        params = parse_qs(raw.decode())
        path = urlparse(self.path).path

        if path == "/apps/zxtm/wizard.fcgi":
            query = parse_qs(urlparse(self.path).query)
            if VULN_MODE and query.get("error") == ["1"]:
                # error=1 skips the wizard's access control (CVE-2024-7593).
                # The mock never stores a user: it only answers what the real
                # handler would, validation errors included.
                username = params.get("newusername", [""])[0]
                password1 = params.get("password1", [""])[0]
                password2 = params.get("password2", [""])[0]
                if not VALID_NAME.match(username):
                    self._send(200, WIZARD_BAD_NAME)
                elif password1 != password2:
                    self._send(200, WIZARD_BAD_PW)
                else:
                    self._send(200, WIZARD_OK)
            else:
                self.send_response(302)
                self.send_header("Location", "/apps/zxtm/login.cgi")
                self.send_header("Content-Length", "0")
                self.end_headers()

        elif path == "/apps/zxtm/login.cgi":
            self._send(200, b"<html><head><title>Login (Virtual Traffic Manager)</title></head></html>")
        else:
            self._send(404, b"Not found")

    def do_GET(self):
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
