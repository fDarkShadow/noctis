#!/usr/bin/env python3
"""daloRADIUS dologin.php reflected XSS mock.

DALORADIUS_XSS_MODE:
  vuln     /daloradius/dologin.php reflects operator_user unescaped next to a radius.operators query error
  patched  operator_user is HTML-escaped and no query error is shown
  echo     honeypot: reflects the input unescaped but has no query error
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("DALORADIUS_XSS_MODE", "patched")
LOGIN = "<html><head><title>daloRADIUS</title></head><body><h1>daloRADIUS</h1><form action=\"dologin.php\"></form><div> daloRADIUS Copyright &copy; 2007</div></body></html>"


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
        if self.path == "/daloradius/login.php":
            return self._send(200, LOGIN)
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        data = parse_qs(self.rfile.read(n).decode(), keep_blank_values=True)
        if self.path == "/daloradius/dologin.php":
            user = data.get("operator_user", [""])[0]
            if MODE == "vuln":
                return self._send(200, "<html><body>Database error: SELECT * FROM radius.operators WHERE username='%s'</body></html>" % user)
            if MODE == "echo":
                return self._send(200, "<html><body>Login failed for %s</body></html>" % user)
            return self._send(200, "<html><body>Login failed for %s</body></html>" % html.escape(user))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
