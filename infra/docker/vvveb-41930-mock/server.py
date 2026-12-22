#!/usr/bin/env python3
"""phpMyAdmin front page as published by the Vvveb Apache Compose file (CVE-2026-41930).

PMA_MODE: vuln (signed in as vvveb) | patched (login form) | other (another application's phpMyAdmin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PMA_MODE", "patched")


def home(user, database):
    return (
        "<!doctype html><html><head><title>127.0.0.1 / db | phpMyAdmin 5.2.3</title></head><body>"
        '<a href="index.php?route=/database/structure&db=%s">%s</a>'
        '<ul><li class="list-group-item">\n                Protocol version:                10\n</li>'
        '<li class="list-group-item">\n                User:                %s@172.18.0.3\n              </li></ul>'
        "</body></html>" % (database, database, user)
    )


LOGIN = (
    "<!doctype html><html><head><title>phpMyAdmin</title></head><body>"
    '<form method="post"><input type="text" name="pma_username" id="input_username">'
    '<input type="password" name="pma_password"></form></body></html>'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/":
            code, page = 404, "Not Found"
        elif MODE == "vuln":
            code, page = 200, home("vvveb", "vvveb")
        elif MODE == "other":
            code, page = 200, home("root", "shop")
        else:
            code, page = 200, LOGIN
        data = page.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
