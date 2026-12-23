#!/usr/bin/env python3
"""Roundcube login page + login action with the virtuser_query plugin (CVE-2026-48842).

vuln: a login whose user name carries \\' then SLEEP(n) waits n seconds (the quote escapes the escaping).
patched: every login answers at once. RC_PLUGIN=0 disables the plugin, RC_SLOW=1 makes every login slow,
RC_VERSION overrides the announced rcversion, RC_PREFIX the directory, RC_OTHER=1 serves another product.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("RC_MODE", "patched") == "vuln"
VERSION = os.environ.get("RC_VERSION", "10615" if VULN else "10616")
PLUGIN = os.environ.get("RC_PLUGIN", "1") == "1"
SLOW = os.environ.get("RC_SLOW", "") == "1"
PREFIX = os.environ.get("RC_PREFIX", "")
OTHER = os.environ.get("RC_OTHER", "") == "1"
SESSION, TOKEN = "0123456789abcdef", "NoctisToken123"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self, code):
        title = "Other Mail" if OTHER else "Roundcube Webmail :: Welcome to Roundcube Webmail"
        fields = "" if OTHER else '<input id="rcmloginuser"><input id="rcmloginpwd">'
        self._send(code, f"<html><head><title>{title}</title></head><body><form>{fields}</form>"
                         f'<script>rcmail.set_env({{"task":"login","rcversion":{VERSION},'
                         f'"request_token":"{TOKEN}"}});</script></body></html>',
                   {"Set-Cookie": f"roundcube_sessid={SESSION}; path=/; HttpOnly"})

    def do_GET(self):
        if self.path.split("?", 1)[0] == PREFIX + "/":
            self._page(200)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if self.path.split("?", 1)[0] != PREFIX + "/":
            return self._send(404, "Not found")
        if form.get("_token", [""])[0] != TOKEN or f"roundcube_sessid={SESSION}" not in (self.headers.get("Cookie") or ""):
            return self._send(403, "Request check failed")
        user = form.get("_user", [""])[0].lower()
        m = re.match(r"^\\' union select sleep\((\d+)\)#@", user)
        if VULN and PLUGIN and m:
            time.sleep(min(int(m.group(1)), 10))
        if SLOW:
            time.sleep(6)
        self._page(401)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
