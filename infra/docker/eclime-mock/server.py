#!/usr/bin/env python3
"""Eclime mock — CVE-2010-4851 (index.php ref SQLi) and CVE-2010-4852 (login.php reason XSS).

ECLIME_MODE:
  vuln     Eclime home page; ref quote -> MySQL syntax error; reason reflected unencoded.
  sqli     only the SQL injection is present (reason encoded).
  xss      only the XSS is present (ref cast to int).
  patched  Eclime home page, ref cast to int, reason HTML-encoded.
  other    not Eclime: home page lacks the markers, every quirk present (must stay clean).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("ECLIME_MODE", "patched")
DIRS = ("", "/eclime", "/eclime/catalog")
SQLI = MODE in ("vuln", "sqli", "other")
XSS = MODE in ("vuln", "xss", "other")
ERR = ("You have an error in your SQL syntax; check the manual that corresponds "
       "to your MySQL server version for the right syntax to use near '''' at line 1")

HOME = ("<html><body><a href=\"/\">eclime</a>"
        "<span> e-commerce software.</span></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        if u.path in [d + "/index.php" for d in DIRS]:
            ref = q.get("ref", [""])[0]
            if SQLI and "'" in ref:
                return self._send(200, "<html><body><b>Warning</b>: %s</body></html>" % ERR)
            if MODE == "other":
                return self._send(200, "<html><body><h1>Welcome</h1></body></html>")
            return self._send(200, HOME)
        if u.path in [d + "/login.php" for d in DIRS]:
            reason = q.get("reason", [""])[0]
            shown = reason if XSS else html.escape(reason)
            return self._send(200, "<html><body><p>Login failed: %s</p></body></html>" % shown)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
