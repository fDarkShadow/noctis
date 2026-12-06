#!/usr/bin/env python3
# Mock for IBM GCM16/GCM32 Global Console Manager avctalert.php key reflected
# cross-site scripting (CVE-2014-3080, firmware before 1.20.20.23447).
#
# GCM_MODE
#   vuln      : login.php carries the GCM brand; avctalert.php prints the key
#               parameter as received.
#   patched   : same pages, key is HTML-escaped (fixed firmware).
#   reflector : not a GCM — login.php has the brand, but every *.php path,
#               existing or not, prints its parameters decoded and unescaped
#               (generic reflector, must be stopped by the absent-script control).
#   nobrand   : vulnerable avctalert.php but the login page lacks the brand.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("GCM_MODE", "patched")

LOGIN = """<html><head><title>{title}</title></head>
<body><form action="login.php" method="post">
<table><tr><td>{brand}</td></tr>
<tr><td>User Name:</td><td><input name="username"></td></tr>
<tr><td>Password:</td><td><input type="password" name="password"></td></tr>
</table></form></body></html>
"""

ALERT = "<html><body><h3>Alert</h3><p>Alert key: {key}</p></body></html>"
NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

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
        parts = urlsplit(self.path)
        path = parts.path
        params = dict(parse_qsl(parts.query, keep_blank_values=True))

        if path == "/login.php":
            if MODE == "nobrand":
                self._send(200, LOGIN.format(title="Switch", brand="Console"))
            else:
                self._send(200, LOGIN.format(title="IBM", brand="GCM16 Global Console Manager"))
            return

        if MODE == "reflector" and path.endswith(".php"):
            self._send(200, "<html><body>" + " ".join(params.values()) + "</body></html>")
            return

        if path == "/avctalert.php":
            key = params.get("key", "")
            if MODE == "patched":
                key = html.escape(key)
            self._send(200, ALERT.format(key=key))
            return

        self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
