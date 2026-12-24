#!/usr/bin/env python3
"""Adminer login page (CVE-2025-43960). ADMINER_VERSION sets the release; ADMINER_MODE=other serves a page that
prints the same version without being Adminer."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("ADMINER_VERSION", "5.4.3")
TITLE = "Other Tool" if os.environ.get("ADMINER_MODE") == "other" else "Adminer"
PAGE = f"""<!DOCTYPE html>
<title>Login - {TITLE}</title>
<form action='' method='post'><input name="auth[server]"><input type='submit' value='Login'></form>
<div id="menu"><h1>
<a href='https://www.adminer.org/' id='h1'>{TITLE}</a> <span class="version">{VERSION}</span>
</h1></div>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        ok = self.path == "/"
        body = (PAGE if ok else "Not Found").encode()
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
