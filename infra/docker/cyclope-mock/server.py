#!/usr/bin/env python3
"""Cyclope Employee Surveillance Solution mock — CVE-2012-10047.

GET /index.php serves the console login page. POST /index.php act=auth-login runs a
tiny SQL emulation on `username`: a derived-table "(select * from (select(sleep(n)))x)"
sleeps n s once whatever the row count; the login never succeeds (same page back).

CYCLOPE_MODE:
  vuln     the username is injectable (SLEEP honoured).
  patched  the username is escaped — the same page, no delay.
  tarpit   not vulnerable, but a WAF delays every request whose body contains SLEEP
           by the same 8 s.
  other    not Cyclope: a generic 200 page.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("CYCLOPE_MODE", "patched")
SLEEP_RE = re.compile(r"\(\s*select\s+\*\s+from\s+\(\s*select\s*\(\s*sleep\(\s*(\d+)\s*\)\s*\)\s*\)\s*\w+\s*\)", re.I)

LOGIN = ("<html><head><title>Cyclope Employee Surveillance Solution - Login</title></head>"
         "<body><h1>Cyclope Employee Surveillance Solution</h1>"
         "<form method=\"post\" action=\"index.php\"><input name=\"act\" value=\"auth-login\">"
         "<input name=\"username\"><input name=\"password\" type=\"password\"></form></body></html>\n")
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

    def _page(self):
        return OTHER if MODE == "other" else LOGIN

    def do_GET(self):
        if self.path.split("?")[0] in ("/", "/index.php"):
            self._send(200, self._page())
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if self.path.split("?")[0] != "/index.php":
            return self._send(404, "Not found")
        if MODE in ("vuln", "tarpit"):
            user = parse_qs(raw).get("username", [""])[0]
            m = SLEEP_RE.search(user)
            if m:
                s = int(m.group(1))
                if MODE == "vuln":
                    time.sleep(s)
                elif s > 0:
                    time.sleep(8)
        self._send(200, self._page())


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
