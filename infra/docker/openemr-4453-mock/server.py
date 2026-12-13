#!/usr/bin/env python3
# Mock for CVE-2015-4453 — OpenEMR interface/billing/sl_eob_search.php ignoreAuth=1 authentication bypass.
#
# OPENEMR_MODE
#   vuln    : "?ignoreAuth=1" skips the login check — the EOB search page is served; without it, redirect to login.
#   patched : the login check always runs — redirect to the login page.
#   const   : serves the page to every request (honeypot — must not be reported).
# OPENEMR_DIR : install path, default "/openemr"; other paths answer 404.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OPENEMR_MODE", "patched")
DIR = os.environ.get("OPENEMR_DIR", "/openemr")
PAGE = DIR + "/interface/billing/sl_eob_search.php"
PAGE_HTML = "<html><head><title>EOB Posting - Search</title></head><body><form>Search</form></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != PAGE:
            return self._send(404, "Not found")
        q = parse_qs(parts.query, keep_blank_values=True)
        if MODE == "const" or (MODE == "vuln" and q.get("ignoreAuth") == ["1"]):
            return self._send(200, PAGE_HTML)
        self._send(302, "", {"Location": DIR + "/interface/login/login.php?site=default"})

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
