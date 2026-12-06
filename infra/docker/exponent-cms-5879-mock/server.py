#!/usr/bin/env python3
"""Exponent CMS mock — CVE-2017-5879 (source_selector.php src blind SQL injection).

GET /source_selector.php serves a page with the Exponent generator tag. `src` is run
through a tiny SQL emulation: "(select * from (select(sleep(n)))x)" sleeps n s once
whatever the row count.

EXPONENT_MODE:
  vuln     src is injectable (SLEEP honoured).
  patched  2.4.2 behaviour: src stripped to [A-Za-z0-9@-] — same page, no delay.
  tarpit   not vulnerable, but a WAF delays every request whose src holds SLEEP by 8 s.
  other    not Exponent: a generic 200 page.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EXPONENT_MODE", "patched")
SLEEP_RE = re.compile(r"\(\s*select\s+\*\s+from\s+\(\s*select\s*\(\s*sleep\(\s*(\d+)\s*\)\s*\)\s*\)\s*\w+\s*\)", re.I)

PAGE = ('<!DOCTYPE html><html><head><title>Select a source</title>'
        '<meta name="Generator" content="Exponent Content Management System - v2.4.1" />'
        '</head><body><h1>Blog</h1></body></html>\n')
OTHER = "<html><head><title>Welcome</title></head><body>It works</body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/source_selector.php":
            return self._send(404, "Not found")
        if MODE == "other":
            return self._send(200, OTHER)
        src = parse_qs(u.query).get("src", [""])[0]
        if MODE == "patched":
            src = re.sub(r"[^A-Za-z0-9@-]", "", src)
        m = SLEEP_RE.search(src)
        if m:
            s = int(m.group(1))
            if MODE == "vuln":
                time.sleep(s)
            elif MODE == "tarpit" and s > 0:
                time.sleep(8)
        self._send(200, PAGE)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
