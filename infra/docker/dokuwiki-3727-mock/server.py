#!/usr/bin/env python3
# Mock for CVE-2011-3727 — DokuWiki 2009-12-25c lib/tpl/index.php path disclosure.
#
# PHP (display_errors=On, html_errors) prints, for the template stub that
# calls define() with one argument:
#   <br />\n<b>Warning</b>:  define() expects at least 2 parameters, 1 given in
#   <b>/var/www/dokuwiki/lib/tpl/index.php</b> on line <b>N</b><br />
#
# DOKUWIKI_MODE
#   vuln    : the warning is shown.
#   patched : the stub is gone / errors hidden — empty 200.
#   static  : every path echoes the warning text inside a body that does NOT
#             name lib/tpl/index.php in the "in <b>..</b>" fragment.
# DOKUWIKI_DIR
#   install path, default "/dokuwiki" (exercises the feed's dir loop).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DOKUWIKI_MODE", "patched")
DIR = os.environ.get("DOKUWIKI_DIR", "/dokuwiki")

WARNING = (
    "<br />\n<b>Warning</b>:  define() expects at least 2 parameters, 1 given in "
    "<b>/var/www/dokuwiki/lib/tpl/index.php</b> on line <b>10</b><br />\n"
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
            self._send(200, "<html><body>A page about <b>Warning</b>:  define() expects at "
                            "least 2 parameters, 1 given in <b>the manual</b></body></html>")
        elif path == DIR + "/lib/tpl/index.php":
            self._send(200, WARNING if MODE == "vuln" else "")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
