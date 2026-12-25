#!/usr/bin/env python3
"""TYPO3 sr_feuser_register registration form (CVE-2025-48200). Modes: vuln, patched, noimage."""
import base64
import hashlib
import hmac
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SRFEUSER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/":
            self._send(200, '<html><body><a href="/register">Register</a></body></html>')
        elif path == "/register" and "create" not in query:
            self._send(200, '<p><a href="/register?tx_srfeuserregister_pi1%5Bcmd%5D=create&amp;cHash=ab">Not a member yet?</a></p>')
        elif path == "/register":
            self._send(200, '''<form id="tx-srfeuserregister-pi1-fe_users_form" method="post" action="/register" enctype="multipart/form-data">
<input type="hidden" name="tx_srfeuserregister_pi1[token]" value="0123456789abcdef0123456789abcdef" />
<input type="text" name="FE[fe_users][username]" /></form>''', headers=[("Set-Cookie", "fe_typo_user=mocksession; path=/; HttpOnly")])
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        token = form.get("tx_srfeuserregister_pi1[token]", [""])[0]
        image = form.get("FE[fe_users][image]", [""])[0]
        if self.path != "/register" or token != "0123456789abcdef0123456789abcdef" \
                or "fe_typo_user=mocksession" not in self.headers.get("Cookie", ""):
            self._send(200, "<html>Registration form</html>")
            return
        name = re.search(r's:4:"name";s:\d+:"a\.([a-z0-9]+)"', image)
        if MODE == "vuln" and name:
            self._send(200, f'<p class="tx-srfeuserregister-pi1-error">The file extension {name.group(1)} is not allowed.</p>')
        elif MODE == "noimage":
            self._send(200, '<p class="tx-srfeuserregister-pi1-error">Please enter a username.</p>')
        else:
            self._send(200, "<html>Oops, an error occurred! Code: 2026</html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
