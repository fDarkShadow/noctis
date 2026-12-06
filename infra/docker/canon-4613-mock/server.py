#!/usr/bin/env python3
"""Mock Canon MG/MX inkjet printer web UI — CVE-2013-4613 / CVE-2013-4614.

vuln:    GET /English/pages_MacUS/wls_set_content.html -> 200 wireless settings
         form without authentication, showing the stored key in clear text.
patched: the same URL answers 401 (login required); a generic page that merely
         quotes the labels must not match either.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CANON_MODE", "patched") == "vuln"

WLS_PAGE = (
    "<html><head><title>Canon MG5300 series</title></head><body>"
    "<form action='cgi_lan.cgi' method='post'><table>"
    "<tr><td>SSID:</td><td>noctis-lab</td></tr>"
    "<tr><td>Security</td></tr>"
    "<tr><td>Authentication Type:</td><td>WPA2-PSK</td></tr>"
    "<tr><td>Passphrase:</td><td><input type='text' name='passphrase' value='NOCTIS-secret-key-1'></td></tr>"
    "</table></form></body></html>"
)

INFO_PAGE = (
    "<html><body><p>Canon printer. Authentication Type: see manual. "
    "Passphrase: n/a</p></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/English/pages_MacUS/wls_set_content.html":
            if VULN_MODE:
                self._send(200, WLS_PAGE)
            else:
                self._send(401, "Authentication required", headers={"WWW-Authenticate": 'Basic realm="Canon"'})
        elif path == "/":
            self._send(200, INFO_PAGE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
