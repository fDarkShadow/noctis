#!/usr/bin/env python3
"""FlexWATCH network video server mock (CVE-2003-1160).

The embedded GoAhead-Webs server protects /admin/ by URL prefix. FLEXWATCH_MODE:
  vuln    — /admin/aindex.htm needs the password (401), //admin/aindex.htm is
            served without it (the bypass).
  patched — both paths need the password (401).
  open    — no admin password configured: both paths serve the menu, nothing
            is bypassed (the feed must stay silent).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FLEXWATCH_MODE", "patched")

ADMIN_MENU = """<html><head><title>FlexWATCH Administration</title></head>
<body>
<h2>FlexWATCH Network Video Server - Administration</h2>
<ul>
<li><a href="admin.htm">System Configuration</a></li>
<li><a href="videocfg.htm">Video Configuration</a></li>
<li><a href="netcfg.htm">Network Configuration</a></li>
</ul>
</body></html>
"""

INDEX = """<html><head><title>FlexWATCH</title></head>
<body><a href="/admin/aindex.htm">Administration</a></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "GoAhead-Webs"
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

    def _unauthorized(self):
        self._send(401, "<html><body><h2>Access Denied</h2></body></html>",
                   extra={"WWW-Authenticate": 'Basic realm="FlexWATCH"'})

    def do_GET(self):
        # http.server collapses leading "//" in self.path (CPython gh-87389);
        # read the target exactly as sent from the request line instead.
        parts = self.requestline.split(" ")
        raw = parts[1] if len(parts) >= 2 else self.path
        path = raw.split("?", 1)[0]
        if path in ("/", "/index.htm"):
            self._send(200, INDEX)
        elif path == "/admin/aindex.htm":
            # GoAhead's prefix check matches "/admin" here.
            if MODE == "open":
                self._send(200, ADMIN_MENU)
            else:
                self._unauthorized()
        elif path == "//admin/aindex.htm":
            # "//admin" does not start with "/admin": the vulnerable build skips
            # the password check, the fixed build normalises the URL first.
            if MODE in ("vuln", "open"):
                self._send(200, ADMIN_MENU)
            else:
                self._unauthorized()
        else:
            self._send(404, "<html><body>Page not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
