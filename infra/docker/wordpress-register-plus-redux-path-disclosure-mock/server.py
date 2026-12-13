#!/usr/bin/env python3
"""WordPress Register Plus Redux plugin path disclosure mock.

RPR_MODE:
  vuln     the plugin file answers with a PHP fatal error naming its path
  patched  the plugin file answers with an empty page
  echo     honeypot: every path returns the same fatal error text
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("RPR_MODE", "patched")
ERR = ("<br />\n<b>Fatal error</b>:  Call to undefined function add_action() in "
       "<b>/var/www/wp-content/plugins/register-plus-redux/register-plus-redux.php</b> on line 28<br />\n")
PLUGIN = "/wp-content/plugins/register-plus-redux/register-plus-redux.php"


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
        p = self.path.split("?")[0]
        if MODE == "echo":
            return self._send(200, ERR)
        if p == PLUGIN:
            return self._send(200, ERR if MODE == "vuln" else "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
