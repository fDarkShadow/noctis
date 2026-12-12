#!/usr/bin/env python3
"""phpMyAdmin show_config_errors.php path disclosure mock (CVE-2012-1902).

PMA_MODE:
  vuln     show_config_errors.php prints the PHP "Failed opening required" fatal error with the
           absolute file path
  patched  show_config_errors.php answers an empty 200 page (error display off)
  blanket  honeypot: every .php path prints the same fatal error naming show_config_errors.php
PMA_BASE: install dir, default "/phpmyadmin" ("" = web root); other paths answer 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PMA_MODE", "patched")
BASE = os.environ.get("PMA_BASE", "/phpmyadmin").rstrip("/")
ERR = ("<br />\n<b>Warning</b>:  require_once(./libraries/Config.class.php): failed to open stream: "
       "No such file or directory in <b>/var/www/phpmyadmin/show_config_errors.php</b> on line <b>10</b><br />\n"
       "<br />\n<b>Fatal error</b>:  require_once(): Failed opening required './libraries/Config.class.php' "
       "(include_path='.:/usr/share/php') in <b>/var/www/phpmyadmin/show_config_errors.php</b> on line <b>10</b><br />\n")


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
        if MODE == "blanket" and path.endswith(".php"):
            return self._send(200, ERR)
        if path == BASE + "/show_config_errors.php":
            return self._send(200, ERR if MODE == "vuln" else "")
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
