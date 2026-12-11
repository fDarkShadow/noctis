#!/usr/bin/env python3
"""Siemens (Vanderbilt) IP camera mock — CVE-2016-9155.

SIEMENSCAM_MODE:
  vuln    — /cgi-bin/readfile.cgi?query=ADMINID returns the admin account
            JavaScript variables without authentication.
  vuln_echo — every readfile.cgi query returns the same page (control must
            reject this: not reported).
  patched — the CGI demands authentication (401).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SIEMENSCAM_MODE", "patched")

PAGE = ('var Adm_ID="admin";\nvar Adm_Pass1="mock-pass";\n'
        'var Adm_Pass2="mock-pass";\nvar Language="EN";\n')


class Handler(BaseHTTPRequestHandler):
    server_version = "Boa by topco"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path != "/cgi-bin/readfile.cgi":
            self._send(404, "Not found")
        elif MODE == "vuln" and query == "query=ADMINID":
            self._send(200, PAGE)
        elif MODE == "vuln_echo":
            self._send(200, PAGE)
        elif MODE == "patched":
            self._send(401, "Unauthorized")
        else:
            self._send(200, "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
