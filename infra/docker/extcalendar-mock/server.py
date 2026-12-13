#!/usr/bin/env python3
"""ExtCalendar 2 mock — admin_events.php cookie SQL injection authentication bypass.

EXTCAL_MODE:
  vuln     the cookies are placed in "WHERE user='<u>' AND pass='<p>'": "<x>' or '1'= '<n>" is true when n == 1.
  patched  cookies are escaped: the admin page is never shown without a real login.
  open     honeypot showing the admin page to everyone (controls fail -> clean).
EXTCAL_DIR  install folder, default "/ext".
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("EXTCAL_MODE", "patched")
DIR = os.environ.get("EXTCAL_DIR", "/ext")
COND = re.compile(r"^.* ' or '1'= ?'(\d)$")
ADMIN = "<html><body><h1>Event Administration</h1><a href=\"logout.php\">Logout</a></body></html>"
LOGIN = "<html><body><h1>Login</h1><form method=\"post\">user</form></body></html>"


def cookies(header):
    out = {}
    for part in header.split("; "):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v
    return out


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
        u = urlsplit(self.path)
        if u.path == DIR + "/calendar.php":
            return self._send(200, "<html><body>Events<div>Powered by <a>ExtCalendar</a></div></body></html>".replace("<a>", "<a href=\"#\">"))
        if u.path != DIR + "/admin_events.php":
            return self._send(404, "Not Found")
        if MODE == "open":
            return self._send(200, ADMIN)
        c = cookies(self.headers.get("Cookie", ""))
        m = COND.match(c.get("ext20_username", ""))
        if MODE == "vuln" and m and m.group(1) == "1":
            return self._send(200, ADMIN)
        self._send(200, LOGIN)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
