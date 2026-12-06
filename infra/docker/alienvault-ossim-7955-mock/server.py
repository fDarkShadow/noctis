#!/usr/bin/env python3
"""AlienVault OSSIM/USM web UI mock — authentication bypass through the
"AV Report Scheduler" User-Agent (CVE-2016-7955) and the gauge.php injection
that OpenVAS NVT 2017/gb_alienvault_ossim_usm_mult_vuln.nasl chains with it.

OSSIM < 5.3.1: session.inc logcheck() lets a request whose User-Agent is
"AV Report Scheduler" through without a login. /dashboard/sections/widgets/
data/gauge.php then unserializes the `value` parameter and pastes its `type`
member into a query; a failing query prints MySQL's error in the page.

The SQL engine is emulated: only
  <anything> AND extractvalue(rand(),concat(0x3a,(SELECT <a>*<b>)))-- 
is evaluated (XPath error carrying the product); no subprocess/eval/file I/O.

OSSIM_MODE
  vuln     login skipped for the scheduler User-Agent; other requests are
           redirected to the login page.
  open     no login at all (every request is served).
  patched  5.3.1: the login is always required (302 to the login page).
  reflect  patched, but the 302-less error page echoes the raw query string
           (a reflector: the product must not appear in it).
OSSIM_DIR  web root of the install (default "/ossim").
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("OSSIM_MODE", "patched")
DIR = os.environ.get("OSSIM_DIR", "/ossim").rstrip("/")
GAUGE = DIR + "/dashboard/sections/widgets/data/gauge.php"
LOGIN = DIR + "/session/login.php"
SERIAL = re.compile(r'^a:1:\{s:4:"type";s:(\d+):"(.*)";\}$', re.S)
XPATH = re.compile(
    r"extractvalue\(rand\(\),concat\(0x3a,\(SELECT (\d+)\*(\d+)\)\)\)--\s*$")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.7 (Ubuntu)"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorised(self):
        if MODE == "open":
            return True
        if MODE == "vuln":
            return self.headers.get("User-Agent", "") == "AV Report Scheduler"
        return False

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != GAUGE:
            if parsed.path == LOGIN:
                return self._send(200, "<html><title>AlienVault - Login</title></html>")
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        if not self._authorised():
            if MODE == "reflect":
                return self._send(
                    200, "<html><body>Invalid request: %s</body></html>" % self.path)
            return self._send(302, "", extra={"Location": LOGIN})
        q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        m = SERIAL.match((q.get("value") or [""])[0])
        if not m or int(m.group(1)) != len(m.group(2).encode()):
            return self._send(200, "<html><body>No data</body></html>")
        x = XPATH.search(m.group(2))
        if x:
            prod = int(x.group(1)) * int(x.group(2))
            return self._send(
                200, "<html><body>ERROR: XPATH syntax error: ':%d'</body></html>" % prod)
        self._send(200, "<html><body>No data</body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
