#!/usr/bin/env python3
"""Human Resource Management System state.php XSS mock (CVE-2025-40685), written from the advisory.

HRMS_MODE
  vuln      /state.php and /hrm/state.php write searcstate raw into the search field
  patched   searcstate is HTML-escaped
  catchall  every request writes it raw into the same form (the absent-page control must keep it clean)
  other     a state.php without the searcstate field that writes the value raw
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("HRMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        value = parse_qs(u.query).get("searcstate", [""])[0]
        if MODE != "catchall" and u.path not in ("/state.php", "/hrm/state.php"):
            return self._send(404, "Not found")
        if MODE == "patched":
            value = html.escape(value)
        field = "q" if MODE == "other" else "searcstate"
        self._send(200, '<html><form><input name="' + field + '" value="' + value + '"></form></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
