#!/usr/bin/env python3
"""Pentaho BI Server mock — CVE-2009-5099/5100/5101.

PENTAHO5099_MODE:
  vuln     login form without autocomplete=off; ViewAction reflects outputType raw (html).
  loginonly login form without autocomplete=off, ViewAction escapes (QoD 70 branch).
  patched  login form with autocomplete=off; ViewAction escapes.
  other    not Pentaho: every path echoes the request path raw (reflector, must stay clean).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("PENTAHO5099_MODE", "patched")
AC = "" if MODE in ("vuln", "loginonly") else " autocomplete=\"off\""
LOGIN = ("<html><head><title>Pentaho BI Platform</title></head><body><form method=\"POST\">"
         "<table><tr><td colspan=\"2\"><input type='password' name='j_password' size=\"30\"%s></td></tr>"
         "</table></form></body></html>") % AC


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
        if MODE == "other":
            return self._send(200, "<html>" + u.path + "?" + u.query + "</html>")
        if u.path == "/pentaho/Login":
            return self._send(200, LOGIN)
        if u.path == "/pentaho/ViewAction":
            v = parse_qs(u.query).get("outputType", [""])[0]
            v = v if MODE == "vuln" else html.escape(v)
            return self._send(200, "<html><body>Unknown output type: %s</body></html>" % v)
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
