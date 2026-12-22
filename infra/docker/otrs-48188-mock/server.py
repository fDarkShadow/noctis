#!/usr/bin/env python3
"""OTRS / Znuny agent login mock — CVE-2026-48188.

OTRS_MODE: vuln (SLEEP(n) in the login name delays the reply), patched (no delay).
OTRS_PRODUCT / OTRS_VERSION: banner of /public.pl; OTRS_PRODUCT=other serves an unrelated login page.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("OTRS_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("OTRS_PRODUCT", "Znuny")
VERSION = os.environ.get("OTRS_VERSION", "6.5.24" if VULN else "6.5.25")

if PRODUCT == "other":
    LOGIN = '<html><head><title>Login - Helpdesk</title></head><body><input type="hidden" name="Action" value="Login"></body></html>'
else:
    LOGIN = (f'<html><head><title>Login - {PRODUCT}</title></head><body><form>'
             f'<input type="hidden" name="Action" value="Login"/></form><a title="{PRODUCT}">Powered by {PRODUCT}</a></body></html>')
PUBLIC = (f'<html><head><title>{PRODUCT} {VERSION}</title></head><body>'
          f'<a href="#" title="{PRODUCT} {VERSION}">Powered by {PRODUCT}</a></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/otrs/index.pl":
            self._send(200, LOGIN)
        elif self.path == "/otrs/public.pl" and PRODUCT != "other":
            self._send(200, PUBLIC)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        user = parse_qs(self.rfile.read(n).decode()).get("User", [""])[0]
        if self.path != "/otrs/index.pl":
            return self._send(404, "Not found")
        m = re.search(r"' UNION SELECT SLEEP\((\d+)\),0,0 #", user)
        if VULN and m:
            time.sleep(min(int(m.group(1)), 10))
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
