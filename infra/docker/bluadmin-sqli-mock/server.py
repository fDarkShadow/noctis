#!/usr/bin/env python3
"""Bluadmin get_flash_info.php mock. BLU_MODE: vuln (a quote in ver gives the PHP mysql_fetch_array warning), patched (value cast),
alwayserror (every get_flash_info.php request prints the error -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("BLU_MODE", "patched")
ERR = (b"<br /><b>Warning</b>:  mysql_fetch_array(): supplied argument is not a valid MySQL result resource in "
       b"<b>/var/www/get_flash_info.php</b> on line 12<br />"
       b"<br /><b>Warning</b>:  extract() [function.extract]: First argument should be an array in "
       b"<b>/var/www/get_flash_info.php</b> on line 13<br />"
       b"<br /><b>Parse error</b>:  syntax error in <b>/var/www/get_flash_info.php(14) : eval()'d code</b> on line 1<br />")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/get_flash_info.php":
            v = (parse_qs(u.query).get("ver") or [""])[0]
            if MODE == "alwayserror" or (MODE == "vuln" and "'" in v):
                return self._send(200, ERR)
            return self._send(200, b"<html><body>flash=1</body></html>")
        self._send(404, b"Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
