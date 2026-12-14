#!/usr/bin/env python3
"""MySQL Eventum login page email parameter XSS mock.

EVT_MODE:
  vuln     <EVT_DIR>/index.php writes the decoded email value unencoded
  patched  email is HTML-encoded
  echo     every .php path writes it unencoded (control must suppress)
  notitle  like vuln but the page lacks the Eventum login title
EVT_DIR: installation directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("EVT_MODE", "patched")
BASE = os.environ.get("EVT_DIR", "").rstrip("/")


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
        q = parse_qs(u.query)
        email = q.get("email", [""])[0]
        if MODE == "patched":
            email = html.escape(email)
        if u.path == BASE + "/index.php" or (MODE == "echo" and u.path.startswith(BASE + "/") and u.path.endswith(".php")):
            title = "Welcome" if MODE == "notitle" else "Login - Eventum"
            self._send(200, "<html><head><title>%s</title></head><body><input name=\"email\" value=\"%s\"></body></html>" % (title, email))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
