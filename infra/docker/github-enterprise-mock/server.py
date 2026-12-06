#!/usr/bin/env python3
import base64
import hashlib
import hmac
import os
from urllib.parse import quote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("GHE_MODE", "patched") == "vuln"
# Vulnerable appliances sign with the secret shared by every 2.8.0-2.8.6 install;
# fixed ones use a per-appliance secret.
SHARED_SECRET = b"641dd6454584ddabfed6342cc66281fb"
SECRET = SHARED_SECRET if VULN_MODE else b"per-appliance-random-secret-0123456789"
SESSION = base64.b64encode(b"\x04\x08{\x06I\"\x0fsession_id\x06:\x06ETI\"\x0aabcdef\x06;\x00T")


def signed_cookie():
    sig = hmac.new(SECRET, SESSION, hashlib.sha1).hexdigest()
    return "_gh_manage=" + quote(SESSION.decode() + "--" + sig, safe="") + "; path=/; HttpOnly"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == "/setup/unlock":
            self._send(200, "<html><body><h1>Management Console</h1>"
                            "<form>Password <input type=password></form></body></html>",
                       {"Set-Cookie": signed_cookie()})
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
