#!/usr/bin/env python3
# Mock for CruxPA 2.00 login.php txtusername reflected cross-site scripting
# (CVE-2010-2718).
#
# CRUXPA_MODE
#   vuln      : login.php re-renders the login form with txtusername echoed
#               unescaped in the value attribute (CruxPA 2.00).
#   patched   : same page, txtusername is HTML-escaped.
#   reflector : not CruxPA (but prints the brand) — every *.php path, existing or not, prints the POST
#               fields unescaped (generic reflector, stopped by the control).
#   nobrand   : vulnerable login.php but the page carries no CruxPA brand.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl

from mocklib import serve

MODE = os.environ.get("CRUXPA_MODE", "patched")

LOGIN = """<html><head><title>{brand}</title></head>
<body><h2>{brand} Login</h2><form action="login.php" method="post">
Username: <input type="text" name="txtusername" value="{user}">
Password: <input type="password" name="txtpassword">
<input type="submit" name="cmdSubmit" value="Submit"></form></body></html>
"""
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

    def _form(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return dict(parse_qsl(self.rfile.read(n).decode("latin-1"), keep_blank_values=True))

    def do_GET(self):
        if self.path.split("?")[0] == "/login.php":
            brand = "Portal" if MODE == "nobrand" else "CruxPA"
            self._send(200, LOGIN.format(brand=brand, user=""))
        else:
            self._send(404, NOT_FOUND)

    def do_POST(self):
        path = self.path.split("?")[0]
        form = self._form()
        if MODE == "reflector" and path.endswith(".php"):
            self._send(200, "<html><title>CruxPA</title><body>" + " ".join(form.values()) + "</body></html>")
            return
        if path == "/login.php":
            user = form.get("txtusername", "")
            if MODE == "patched":
                user = html.escape(user)
            brand = "Portal" if MODE == "nobrand" else "CruxPA"
            self._send(200, LOGIN.format(brand=brand, user=user))
            return
        self._send(404, NOT_FOUND)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
