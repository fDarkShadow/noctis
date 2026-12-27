#!/usr/bin/env python3
# Login pages of Kashipara Responsive School Management System. Modes: vuln, patched, echo, other.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("SMSA_MODE", "patched")
PAGES = {"/smsa/teacher_login.php", "/smsa/admin_login.php", "/smsa/student_login.php"}

FORM = ("<html><head><title>School Management System</title></head><body>{msg}"
        "<form method='post'><input type='text' name='username'><input type='password' name='password'>"
        "</form></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            values = " ".join(v for vs in query.values() for v in vs)
            return self._send(200, FORM.format(msg=values))
        if MODE == "other" or url.path not in PAGES:
            return self._send(404, "Not Found")
        msg = query.get("error", [""])[0]
        if MODE != "vuln":
            msg = html.escape(msg)
        self._send(200, FORM.format(msg="<p class='error'>%s</p>" % msg if msg else ""))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
