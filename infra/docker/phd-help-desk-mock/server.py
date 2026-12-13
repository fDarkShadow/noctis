#!/usr/bin/env python3
"""PHD Help Desk: the operador field of login.php goes unescaped into a query.

PHD_MODE:
  vuln         a quote in "operador" makes the database error (and a PHP notice for login.php) appear
  patched      the field is escaped, the sign-in page is always shown
  alwayserror  every sign-in POST prints the same SQL error (control must reject it)
PHD_DIR  application folder, default "" (web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("PHD_MODE", "patched")
DIR = os.environ.get("PHD_DIR", "")
LOGIN = ("<html><head><title>PHD Help Desk</title></head><body><h1>PHD Help Desk</h1><form method=post>"
         "<input name=operador><input name=contrasenia type=password></form><a href=reg.php>request access</a>"
         "%s</body></html>")
ERR = ("<br /><b>Notice</b>:  Query failed: You have an error in your SQL syntax; check the manual that corresponds "
       "to your MySQL server version for the right syntax to use near \"'\" at line 1 in "
       "<b>/var/www/phd/login.php</b> on line 52<br />")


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
        if urlsplit(self.path).path == DIR + "/login.php":
            self._send(200, LOGIN % "")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        if urlsplit(self.path).path != DIR + "/login.php":
            return self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        user = dict(parse_qsl(raw, keep_blank_values=True)).get("operador", "")
        if MODE == "alwayserror" or (MODE == "vuln" and "'" in user):
            self._send(200, LOGIN % ERR)
        else:
            self._send(200, LOGIN % "<p>Invalid user</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
