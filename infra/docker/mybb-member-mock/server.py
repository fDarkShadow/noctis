#!/usr/bin/env python3
"""MyBB member.php: the "uid" parameter of the profile action goes unescaped into a query.

MBMEMBER_MODE:
  vuln         a single quote in "uid" makes MyBB print its internal SQL error page
  patched      uid is cast to an integer, the profile page is always shown
  alwayserror  page that prints the same SQL error on every request (control must reject it)
MBMEMBER_DIR  MyBB folder, default "" (web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("MBMEMBER_MODE", "patched")
DIR = os.environ.get("MBMEMBER_DIR", "")
ERR = ("<html><head><title>MyBB SQL Error</title></head><body><h1>MyBB SQL Error</h1>"
       "<p>MyBB has experienced an internal SQL error and cannot continue.</p>"
       "<dt>SQL Error:</dt><dd>1064 - You have an error in your SQL syntax; check the manual that corresponds "
       "to your MySQL server version for the right syntax to use near '%s' at line 1</dd>"
       "<dt>Query:</dt><dd>SELECT * FROM mybb_users WHERE uid='%s'</dd></body></html>")
BOARD = "<html><head><title>My Forum</title></head><body>Powered By MyBB<ul><li>General</li></ul></body></html>"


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
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path != DIR + "/member.php" or params.get("action") != "profile":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        elif MODE == "alwayserror":
            self._send(200, ERR % (params.get("uid", ""), params.get("uid", "")))
        elif MODE == "vuln" and "'" in params.get("uid", ""):
            u = params.get("uid", "")
            self._send(200, ERR % (u, u))
        else:
            self._send(200, BOARD)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
