#!/usr/bin/env python3
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

# MANGO_MODE: vuln (username printed raw in the login form), patched (username HTML-encoded),
# noprod (reflects raw but is not Mango Automation)
MODE = os.environ.get("MANGO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, user=""):
        prod = "Mango Automation" if MODE != "noprod" else "Other SCADA"
        return ('<html><head><meta name="generator" content="' + prod + '"></head><body class="welcomeToMango">'
                '<form id="loginForm"><input name="username" value="' + user + '"></form></body></html>')

    def do_GET(self):
        if self.path == "/login.htm":
            return self._send(200, self._page())
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if self.path != "/login.htm":
            return self._send(404, "Not found")
        user = (form.get("username") or [""])[0]
        if MODE == "patched":
            user = html.escape(user, quote=True)
        self._send(200, self._page(user))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
