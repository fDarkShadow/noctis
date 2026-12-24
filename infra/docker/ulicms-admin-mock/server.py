#!/usr/bin/env python3
"""UliCMS administration panel under /dist. Modes: vuln, patched (permission enforced), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
LOGIN = ('<html><head><title>[Sample Page] - UliCMS</title></head><body><form id="login-form">'
         '<input type="hidden" name="sClass" value="SessionManager" /></form></body></html>')
TYPE_ERROR = ("<div class='ulicms-error'>TypeError: User::setUsername(): Argument #1 ($username) must be of type "
              "string, null given, called in /var/www/html/dist/content/modules/core_users/controllers/"
              "UserController.php on line 34</div>")
DENIED = "<div class='ulicms-error'>App\\Exceptions\\AccessDeniedException: Access denied</div>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><head><title>Admin</title></head><body>Sign in</body></html>")
        if self.path == "/dist/admin/":
            return self._send(200, LOGIN)
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        call = (form.get("sClass"), form.get("sMethod"))
        if self.path == "/dist/admin/index.php" and call == (["UserController"], ["create"]):
            return self._send(500, TYPE_ERROR if MODE == "vuln" else DENIED)
        return self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
