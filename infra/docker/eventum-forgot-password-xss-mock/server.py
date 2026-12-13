#!/usr/bin/env python3
"""Eventum forgot_password.php path XSS mock.

EVENTUM_MODE:
  vuln     /htdocs/forgot_password.php/<path info> echoes the path info unencoded
  patched  the path info is HTML-encoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("EVENTUM_MODE", "patched")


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
        path = unquote(self.path)
        if path == "/htdocs/index.php":
            return self._send(200, "<html><title>Login - Eventum</title></html>")
        pre = "/htdocs/forgot_password.php"
        if path.startswith(pre):
            info = path[len(pre):]
            if MODE != "vuln":
                info = html.escape(info)
            return self._send(200, "<html><title>Forgot Password - Eventum</title><form action=\"%s\"></form></html>" % info)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
