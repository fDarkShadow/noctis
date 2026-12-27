#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from html import escape
from mocklib import serve

MODE = os.environ.get("ITOP_MODE", "patched")
# Login page markup of a real iTop 3.2.0; vuln prints the logo block on several lines as the 3.1 template does.
# other: a login page of another product with the same field names.
VERSION = {"vuln": "3.1.1-1", "patched": "3.2.0-2", "other": "3.1.1"}[MODE]
NAME = "Ticket Desk" if MODE == "other" else "iTop"
PREFIX = os.environ.get("ITOP_PREFIX", "")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != PREFIX + "/pages/UI.php":
            return self._send(404, "Not found")
        self._send(200, '<!DOCTYPE html><title>%s login</title><div id="login-logo">\n  <a href="http://www.combodo.com/itop">\n'
                        '    <img title="%s version %s" src="/images/logo.png" alt="logo">\n  </a></div>'
                        '<form id="login_form" method="post"><input id="user" type="text" name="auth_user"></form>' % (NAME, NAME, VERSION))

if __name__ == "__main__":
    serve(Handler, HTTPServer)
