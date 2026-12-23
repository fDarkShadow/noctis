#!/usr/bin/env python3
import os
import re
from hashlib import md5
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("UMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    FORM = ('<form method="POST" action=""><input type="text" name="loginId" placeholder="email">'
            '<input type="password" name="loginPass"><a href="forget_password.php">Forget your password</a>'
            '<input type="submit" name="login" value="Login"></form>')

    def do_GET(self):
        if self.path == "/login.php":
            return self._send(200, self.FORM)
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        login = parse_qs(data).get("loginId", [""])[0]
        if self.path != "/login.php":
            return self._send(404, "Not found")
        if MODE == "vuln" and re.search(r"' OR '1'='1' -- $", login):
            return self._send(302, "", headers={"Location": "index.php"})
        if MODE == "redirect":
            return self._send(302, "", headers={"Location": "index.php"})
        self._send(200, '<div id="login-alert">Invalid login!</div>' + self.FORM)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
