#!/usr/bin/env python3
# Mock for Kiwi Syslog Server Web Access (gateway.aspx login page).
#
# KIWI_MODE
#   vuln    : failed login says "Invalid password." for Administrator, "Invalid user name." for others.
#   patched : the same generic message for every user name.
#   other   : not Kiwi (no Web Access title), same differing messages elsewhere.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("KIWI_MODE", "patched")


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
        parts = urlsplit(self.path)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path.lower() != "/gateway.aspx":
            return self._send(404, "<html><body>Not found</body></html>")
        title = "Login" if MODE == "other" else "Kiwi Syslog Web Access"
        page = f"<html><head><title>{title}</title></head><body><form>login</form>"
        user = q.get("KiwiLogin$UserName")
        if user is not None:
            if MODE == "patched":
                msg = "Invalid user name or password"
            else:
                msg = "Invalid password" if user == "Administrator" else "Invalid user name"
            page += f"<script>showBalloonHelp('x', 'Authentication Failed.  {msg}.');</script>"
        self._send(200, page + "</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
