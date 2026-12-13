#!/usr/bin/env python3
"""F5 BIG-IP TMUI login mock. BIGIP_MODE: vuln (admin/admin sets the BIGIPAuthCookie cookies), patched (refused),
acceptall (every login sets the cookies -> random-password control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("BIGIP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, b"<html><title>BIG-IP</title></html>")

    def do_POST(self):
        if urlsplit(self.path).path != "/tmui/logmein.html":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        user = (f.get("username") or [""])[0]
        pw = (f.get("passwd") or [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and user == "admin" and pw == "admin"):
            return self._send(302, b"", [("Location", "/tmui/tmui/system/settings/"),
                                         ("Set-Cookie", "BIGIPAuthCookie=0123456789ABCDEF; path=/; secure"),
                                         ("Set-Cookie", "BIGIPAuthUsernameCookie=admin; path=/; secure")])
        self._send(200, b"<html>Authentication failed</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
