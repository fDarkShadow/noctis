#!/usr/bin/env python3
"""Belkin 2307 unprotected web console mock.

BELKIN2307_MODE:
  vuln     an empty-password POST /login.cgi opens the session; /ut_sys.html then shows the password form
  patched  the login needs a password (empty one is refused); /ut_sys.html never shows the form
  echo     honeypot: /ut_sys.html shows the form to everyone (the baseline request must discard it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BELKIN2307_MODE", "patched")
LOGGED_IN = set()  # listener ports (HTTP / HTTPS) with an open session
FORM = ("<html><body><form><input name=\"sysPasswd\"><input name=\"sysConfirmPasswd\">"
        "<input name=\"userOldPswd\"></form></body></html>")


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
        if self.path == "/login.html":
            return self._send(200, '<html><head><meta name="description" content="Belkin 2307" /></head><body>Login</body></html>')
        if self.path == "/ut_sys.html":
            if MODE == "echo" or (MODE == "vuln" and self.server.server_address[1] in LOGGED_IN):
                return self._send(200, FORM)
            return self._send(200, "<html><body>Please log in</body></html>")
        self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n).decode(errors="replace")
        if self.path == "/login.cgi":
            if MODE == "vuln" and "pws=&" in body:
                LOGGED_IN.add(self.server.server_address[1])
            return self._send(200, "<html><body>Login</body></html>")
        self._send(404, "<html><body>Not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
