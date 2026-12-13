#!/usr/bin/env python3
"""MODX browsercheck.inc.php path disclosure mock.

MODX_MODE:
  vuln     /modx/manager/includes/browsercheck.inc.php prints the PHP "Failed opening required" error
  patched  display_errors off: the script answers an empty page
  echo     honeypot: every path answers the same error text
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MODX_MODE", "patched")
ERR = ("<br />\n<b>Warning</b>: require_once(MODX_BASE_PATH/manager/includes/phpSniff.class.php): failed to open stream\n"
       "<br /><b>Fatal error</b>: require_once(): Failed opening required 'MODX_BASE_PATH/manager/includes/phpSniff.class.php' "
       "in <b>/var/www/modx/manager/includes/browsercheck.inc.php</b> on line 3")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, ERR)
        if path == "/modx/manager/includes/browsercheck.inc.php":
            return self._send(200, ERR if MODE == "vuln" else "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
