#!/usr/bin/env python3
"""Caucho Resin resin-admin digest.php digest_realm reflected XSS mock (CVE-2010-2032).

vuln    — /resin-admin/digest.php prints digest_realm unencoded.
patched — same page HTML-encodes it.
"""
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("RESIN_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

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
        if u.path in ("/resin-admin/", "/resin-admin"):
            self._send(200, "<html><body><title>x</title><h1>Resin Admin Login</h1><form>"
                            "<input type=\"password\" name=\"j_password\"></form></body></html>")
        elif u.path == "/resin-admin/digest.php":
            v = parse_qs(u.query).get("digest_realm", [""])[0]
            shown = v if VULN_MODE else escape(v)
            self._send(200, "<html><body><form><input type=\"hidden\" name=\"digest_realm\" "
                            "value=\"%s\"></form></body></html>" % shown)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
