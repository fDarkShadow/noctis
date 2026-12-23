#!/usr/bin/env python3
"""PHPGurukul News Portal admin password recovery page (CVE-2026-128664). Only GET: the feed never submits the form.

NEWS_MODE: vuln (stock form), patched (form asking a one-time code), other (another portal).
NEWS_DIR: folder the application is installed in.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NEWS_MODE", "patched")
DIR = os.environ.get("NEWS_DIR", "")


def page(title):
    fields = '<input class="form-control" type="text" required="" name="username" placeholder="Username">' \
             '<input class="form-control" type="text" required="" name="email" placeholder="Email">'
    if MODE == "patched":
        fields += '<input type="text" name="otp" placeholder="Code received by e-mail">'
    fields += '<input type="password" name="confirmpassword"><input type="password" name="newpassword">'
    return ('<!DOCTYPE html><html lang="en"><head><meta name="author" content="PHPGurukul">\n'
            '<title>%s</title></head><body><form class="form-horizontal" method="post">%s'
            '<button type="submit" name="submit">Reset</button></form></body></html>') % (title, fields)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == DIR + "/admin/forgot-password.php":
            code = 200
            body = page("Forgot Password | Daily Portal" if MODE == "other" else "News Portal | Forgot Password").encode()
        else:
            code, body = 404, b"Not found"
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
