#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("TRUC_MODE", "patched") == "vuln"
DIR = os.environ.get("TRUC_DIR", "/truc")


class Handler(BaseHTTPRequestHandler):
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
        u = urlsplit(self.path)
        if u.path == DIR + "/login.php":
            return self._send(200, "<html><head><title>TRUC 0.11.0 - Login</title></head>"
                                   "<body>Tracking Requirements and Use Cases</body></html>")
        if u.path == DIR + "/login_reset_password_page.php":
            err = parse_qs(u.query).get("error", [""])[0]
            shown = err if VULN_MODE else escape(err)
            return self._send(200, "<html><body><p class='error'>%s</p></body></html>" % shown)
        self._send(404, "<html><body>404 Not Found</body></html>")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
