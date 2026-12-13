#!/usr/bin/env python3
"""D-Link DAP-1522 access point mock — CVE-2020-15896 (NO_NEED_AUTH query
parameter bypasses the web UI authentication check).

DAP1522_MODE=vuln     /bsc_lan.php?NO_NEED_AUTH=1 serves the LAN settings page
                      to an unauthenticated client; without it, the login page.
DAP1522_MODE=blanket  every path answers with the LAN settings page
                      (honeypot / blanket responder) — must give no finding.
DAP1522_MODE=patched  NO_NEED_AUTH is ignored; protected pages show the login page.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("DAP1522_MODE", "patched")

LOGIN = ("<html><head><title>D-LINK CORPORATION, INC | WIRELESS ACCESS POINT : LOGIN</title></head>"
         "<body><form action=\"session.cgi\" method=\"post\">User Name <input name=\"user\">"
         "Password <input type=\"password\" name=\"pwd\"></form></body></html>")
LAN = ("<html><head><title>D-LINK CORPORATION, INC | WIRELESS ACCESS POINT : LAN SETTINGS</title></head>"
       "<body><h1>LAN Settings</h1><h2>DEVICE NAME</h2><input name=\"device_name\" value=\"dlinkap\">"
       "</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if MODE == "blanket":
            self._send(200, LAN)
        elif url.path == "/bsc_lan.php":
            if MODE == "vuln" and q.get("NO_NEED_AUTH") == ["1"]:
                self._send(200, LAN)
            else:
                self._send(200, LOGIN)
        elif url.path in ("/", "/login.php"):
            self._send(200, LOGIN)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
