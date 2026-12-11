#!/usr/bin/env python3
# Mock for CVE-2013-2640 — WordPress MailUp plugin (wp-mailup <= 1.3.1)
# ajax.functions.php reachable without WordPress bootstrap / access check.
#
# PHP (display_errors=On, html_errors) prints, for the script run standalone:
#   <br />\n<b>Fatal error</b>:  Call to undefined function get_option() in
#   <b>/var/www/wp-content/plugins/wp-mailup/ajax.functions.php</b> on line <b>N</b><br />
#
# MAILUP_MODE
#   vuln    : the fatal error is shown.
#   patched : fixed plugin (1.3.2) exits silently — empty 200.
#   static  : every path echoes "Fatal error" text inside a body that does NOT
#             name ajax.functions.php in the "in <b>..</b>" fragment.
# MAILUP_DIR
#   WordPress install path, default "/wordpress" (exercises the feed's dir loop).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MAILUP_MODE", "patched")
DIR = os.environ.get("MAILUP_DIR", "/wordpress")

FATAL = (
    "<br />\n<b>Fatal error</b>:  Call to undefined function get_option() in "
    "<b>/var/www/wordpress/wp-content/plugins/wp-mailup/ajax.functions.php</b> "
    "on line <b>12</b><br />\n"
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
            self._send(200, "<html><body>About <b>Fatal error</b>: handling in <b>the manual</b></body></html>")
        elif path == DIR + "/wp-content/plugins/wp-mailup/ajax.functions.php":
            self._send(200, FATAL if MODE == "vuln" else "")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
