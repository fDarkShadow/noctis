#!/usr/bin/env python3
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PATH = "/cgi-bin/design/html_template/Login.cgi"
LOGIN_OK = '<html><script>location = "webviewer.cgi?ch=1";</script></html>'
LOGIN_BAD = "<html><body>Login failed. Check your ID and password.</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Boa/0.94.14rc21"
    sys_version = ""

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        mode = os.environ.get("VMAX_MODE", "patched")
        n = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(n).decode(), keep_blank_values=True)
        if self.path != PATH:
            self._send(404, "<html><body>404 Not Found</body></html>")
            return
        user = form.get("login_txt_id", [""])[0]
        pw = form.get("login_txt_pw", [""])[0]
        if mode == "always" or (mode == "vuln" and user == "admin" and pw == ""):
            self._send(200, LOGIN_OK)
        else:
            self._send(200, LOGIN_BAD)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
