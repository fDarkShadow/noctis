#!/usr/bin/env python3
"""Mock Brekeke PBX admin login page (CVE-2010-2114, version fingerprint).

BREKEKE_VERSION — version printed on the login page (default 2.4.4.8 vuln, 2.4.5.1 patched)
BREKEKE_LAYOUT  — "pbx" (default): real-looking login page on /pbx/gate
                  "decoy": generic page that mentions "Version 2.4.4.8" without the product title
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BREKEKE_MODE", "patched")
VERSION = os.environ.get("BREKEKE_VERSION", "2.4.4.8" if MODE == "vuln" else "2.4.5.1")
LAYOUT = os.environ.get("BREKEKE_LAYOUT", "pbx")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/pbx/gate" and "bean=pbxadmin.web.PbxLogin" in query:
            if LAYOUT == "decoy":
                return self._send(200, "<html><body>Release notes: Version %s</body></html>" % VERSION)
            return self._send(200, (
                "<html><head><title>Brekeke PBX</title></head><body>"
                "<table><tr><td class=\"title\">Brekeke PBX</td></tr>"
                "<tr><td>Version %s</td></tr></table>"
                "<form method=\"post\" action=\"/pbx/gate\"><input name=\"login_user\">"
                "<input type=\"password\" name=\"login_password\"></form></body></html>" % VERSION))
        return self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
