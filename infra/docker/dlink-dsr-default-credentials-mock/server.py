#!/usr/bin/env python3
"""D-Link DSR web interface mock. DSR_MODE: vuln (admin/admin opens the dashboard), patched (login page again),
acceptall (every password opens it -> control suppresses), busy (admin/admin answers the already-logged-in
notice)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl
from mocklib import serve

MODE = os.environ.get("DSR_MODE", "patched")
LOGIN = b"<html><body><form>Users.UserName Users.Password <input name=button.login.Users.dashboard></form><p>Invalid credentials</p></body></html>"
DASH = (b'<html><body>Logged in as: <b>admin</b> <a class="btnLogout" href="?page=logout">Logout</a> '
        b'<a href="?page=lanSettings.html">LAN</a> <a href="?page=deviceInfo.html">Info</a></body></html>')
BUSY = b"<html><body><p>User Already Logged In</p>If you want to close the other session, please click on <a>here</a></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, b"Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = dict(parse_qsl(self.rfile.read(n).decode("latin-1")))
        if urlsplit(self.path).path != "/scgi-bin/platform.cgi":
            return self._send(404, b"Not found")
        good = form.get("Users.UserName") == "admin" and form.get("Users.Password") == "admin"
        if MODE == "acceptall" or (MODE == "vuln" and good):
            return self._send(200, DASH)
        if MODE == "busy" and good:
            return self._send(200, BUSY)
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
