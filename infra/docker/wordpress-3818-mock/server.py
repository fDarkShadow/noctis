#!/usr/bin/env python3
# Mock for CVE-2011-3818 — WordPress 2.9.2 / 3.0.4 wp-admin/includes/user.php path disclosure.
#
# PHP (display_errors=On, html_errors) prints, for the template stub that
# calls define() with one argument:
#   <br />\n<b>Warning</b>:  define() expects at least 2 parameters, 1 given in
#   <b>/var/www/wordpress/wp-admin/includes/user.php</b> on line <b>N</b><br />
#
# WORDPRESS_MODE
#   vuln    : the error is shown.
#   patched : errors hidden / errors hidden — empty 200.
#   static  : every path echoes the error text inside a body that does NOT
#             name wp-admin/includes/user.php in the "in <b>..</b>" fragment.
# WORDPRESS_DIR
#   install path, default "/wordpress" (exercises the feed's dir loop).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WORDPRESS_MODE", "patched")
DIR = os.environ.get("WORDPRESS_DIR", "/wordpress")

WARNING = (
    "<br />\n<b>Fatal error</b>:  Call to undefined function  add_action() in "
    "<b>/var/www/wordpress/wp-admin/includes/user.php</b> on line <b>3</b><br />\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "static":
            self._send(200, "<html><body>A page about <b>Fatal error</b>:  Call to undefined function add_action() "
                            "in <b>the manual</b></body></html>")
        elif path == DIR + "/wp-admin/includes/user.php":
            self._send(200, WARNING if MODE == "vuln" else "")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
