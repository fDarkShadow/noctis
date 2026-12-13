#!/usr/bin/env python3
"""Simple File Manager fm.php login bypass mock.

SFM_MODE
  vuln     fm.php?u=guest|admin|administrator logs in without a password (page with Home and logout links)
  patched  fm.php only shows the login form
  always   every fm.php request shows the logged-in page (the control must keep it clean)
SFM_DIR (default "") is the directory the application is served under.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("SFM_MODE", "patched")
DIR = os.environ.get("SFM_DIR", "").rstrip("/")
LOGIN = "<html><body><h1>>Simple File Manager</h1><form>Username <input name=u> Password <input name=p></form></body></html>"
HOME = "<html><body><h1>>Simple File Manager</h1><a href='?'>Home</a> <a href='?logout=1'>logout</a></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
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
        if u.path != DIR + "/fm.php":
            return self._send(404, "Not found")
        user = parse_qs(u.query).get("u", [""])[0]
        if MODE == "always" or (MODE == "vuln" and user in ("guest", "admin", "administrator")):
            return self._send(200, HOME)
        self._send(200, LOGIN)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
