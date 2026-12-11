#!/usr/bin/env python3
# Mock for CVE-2015-8669 — phpMyAdmin libraries/config/messages.inc.php path disclosure.
#
# PHP (display_errors=On, html_errors) prints:
#   <br />\n<b>Fatal error</b>:  Call to undefined function PMA_fatalError() in
#   <b>/var/www/phpmyadmin/libraries/config/messages.inc.php</b> on line <b>N</b><br />
#
# PMA_MODE
#   vuln    : the fatal error is shown.
#   patched : fixed script, no output — empty 200.
#   static  : every path quotes the error text in a body that does NOT name
#             libraries/config/messages.inc.php in the "in <path>" fragment.
# PMA_DIR
#   install path, default "/phpmyadmin" (exercises the feed's dir loop).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PMA_MODE", "patched")
DIR = os.environ.get("PMA_DIR", "/phpmyadmin")

ERROR = (
    "<br />\n<b>Fatal error</b>:  Call to undefined function PMA_fatalError() in "
    "<b>/var/www/phpmyadmin/libraries/config/messages.inc.php</b> on line <b>18</b><br />\n"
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
            self._send(200, "<html><body>Docs: <b>Fatal error</b>:  Call to undefined function "
                            "PMA_fatalError() in <b>the manual</b></body></html>")
        elif path == DIR + "/libraries/config/messages.inc.php":
            self._send(200, ERROR if MODE == "vuln" else "")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
