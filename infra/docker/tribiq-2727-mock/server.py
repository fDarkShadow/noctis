#!/usr/bin/env python3
"""Tribiq CMS cmsjs/plugin.js.php path disclosure mock (CVE-2011-2727).

TRIBIQ2727_MODE:
  vuln     plugin.js.php answers with a PHP warning naming the script path
  patched  plugin.js.php answers an empty JavaScript file (errors not displayed)
  echo     honeypot: every path answers the PHP warning text but there is no Tribiq welcome page
TRIBIQ2727_DIR: install folder, default ""; other paths answer 404 (echo mode answers everywhere).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("TRIBIQ2727_MODE", "patched")
DIR = os.environ.get("TRIBIQ2727_DIR", "")
WARNING = ("<br />\n<b>Warning</b>:  Invalid argument supplied for foreach() in "
           "<b>/var/www/tribiq/cmsjs/plugin.js.php</b> on line <b>12</b><br />\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            self._send(200, WARNING)
        elif path == DIR + "/admin/welcome.php":
            self._send(200, "<html><head><title>Tribiq</title></head><body><h1>Welcome to Tribiq CMS</h1></body></html>")
        elif path == DIR + "/cmsjs/plugin.js.php":
            self._send(200, WARNING if MODE == "vuln" else "// no plugins\n", "text/javascript")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
