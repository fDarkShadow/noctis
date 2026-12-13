#!/usr/bin/env python3
"""WP EasyCart mock — CVE-2014-4942 (inc/admin/phpinfo.php disclosure).

EASYCART_MODE:
  vuln     phpinfo.php is served (phpinfo-style page).
  patched  phpinfo.php is gone (404).
EASYCART_DIR: WordPress base (default ""; e.g. "/wordpress").
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("EASYCART_MODE", "patched") == "vuln"
DIR = os.environ.get("EASYCART_DIR", "").rstrip("/")
PATH = DIR + "/wp-content/plugins/wp-easycart/inc/admin/phpinfo.php"

PAGE = ("<html><head><title>PHP</title></head><body><h1>PHP Version 5.5</h1>"
        "<h2><a>phpinfo()</a></h2><table>"
        "<tr><td class=\"e\">System </td><td class=\"v\">Linux mock 5.4</td></tr>"
        "<tr><td class=\"e\">Loaded Configuration File </td><td class=\"v\">/etc/php.ini</td></tr>"
        "</table></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if VULN_MODE and path == PATH:
            self._send(200, PAGE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
