#!/usr/bin/env python3
"""MyBB with the MyTabs plugin: the "tab" parameter of index.php goes unescaped into a query.

MYTABS_MODE:
  vuln         a single quote in "tab" makes MyBB print its internal SQL error page
  patched      tab is cast to an integer, the board index is always shown
  alwayserror  page that prints the same SQL error on every request (control must reject it)
MYTABS_DIR  MyBB folder, default "" (web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("MYTABS_MODE", "patched")
DIR = os.environ.get("MYTABS_DIR", "")
ERR = ("<html><head><title>MyBB SQL Error</title></head><body><h1>MyBB SQL Error</h1>"
       "<p>MyBB has experienced an internal SQL error and cannot continue.</p>"
       "<dt>SQL Error:</dt><dd>1064 - You have an error in your SQL syntax; check the manual that corresponds "
       "to your MySQL server version for the right syntax to use near '\\'' at line 1</dd></body></html>")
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
        if parts.path not in (DIR + "/index.php", DIR + "/"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        elif MODE == "alwayserror":
            self._send(200, ERR)
        elif MODE == "vuln" and "'" in params.get("tab", ""):
            self._send(200, ERR)
        else:
            self._send(200, BOARD)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
