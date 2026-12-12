#!/usr/bin/env python3
"""Mock for HP SMH Insight Diagnostics < 8.5.0-11 hpdiags/globals.php (CVE-2010-3003).

globals.php writes the tabpage parameter into an inline script block without
escaping it (reflected cross-site scripting).

Modes (HPSMH_MODE):
  vuln     tabpage written back raw.
  echo     vulnerable look-alike behind a reflector: every other path also
           echoes the query (TN: witness).
  patched  8.5.0-11: tabpage HTML-encoded.
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("HPSMH_MODE", "patched")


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
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if u.path == "/hpdiags/globals.php":
            tab = q.get("tabpage", [""])[0]
            shown = tab if MODE in ("vuln", "echo") else html.escape(tab)
            self._send(200, "<html><head><title>HP Insight Diagnostics</title>"
                       f'<script>var page = "{shown}.php";</script></head>'
                       "<body>HP Insight Diagnostics Online Edition</body></html>\n")
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
