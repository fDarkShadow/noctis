#!/usr/bin/env python3
"""swDesk: signin.php evaluates ${@...} PHP expressions found in the email/password fields.

SWDESK_MODE:
  vuln     the posted ${@print(md5(A*B))} is evaluated and its output lands in the page
  patched  the sign-in input is escaped and never evaluated
  echo     the sign-in page prints the raw request body back (control: no hash may be reported)
SWDESK_DIR  application folder, default "" (web root).
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("SWDESK_MODE", "patched")
DIR = os.environ.get("SWDESK_DIR", "")
PAGE = ("<html><head><title>Sign In</title></head><body><form method=post><input name=email>"
        "<input name=password type=password></form><p>Powered by swDesk</p>%s</body></html>")
EXPR = re.compile(r"\$\{@print\(md5\((\d+)\*(\d+)\)\)\}")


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
        if urlsplit(self.path).path == DIR + "/signin.php":
            self._send(200, PAGE % "")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        if urlsplit(self.path).path != DIR + "/signin.php":
            return self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if MODE == "echo":
            return self._send(200, PAGE % ("<pre>" + raw + "</pre>"))
        email = dict(parse_qsl(raw, keep_blank_values=True)).get("email", "")
        out = ""
        if MODE == "vuln":
            m = EXPR.search(email)
            if m:
                out = hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest()
        self._send(200, PAGE % ("<p>Invalid login phpi" + out + "</p>"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
