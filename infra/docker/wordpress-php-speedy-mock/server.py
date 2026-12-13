#!/usr/bin/env python3
"""WordPress PHP Speedy admin_container.php mock. Nothing is executed: the PHP is emulated by matching
`<?php print "NOCTIS".(A*B); ?>` in the request body when the page cookie is php://input%00.

SPEEDY_MODE:
  vuln     the body is "included": the print statement is emulated and its output returned
  patched  the page cookie is ignored: a normal page without the body's output
  echo     honeypot: reflects the request body in the page (never evaluates it)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SPEEDY_MODE", "patched")
PATH = "/wp-content/plugins/php_speedy_wp/libs/php_speedy/view/admin_container.php"
CODE = re.compile(r'<\?php print "NOCTIS"\.\((\d+)\*(\d+)\); \?>')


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

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(n).decode("latin-1")
        if self.path != PATH:
            return self._send(404, "Not found")
        cookie = self.headers.get("Cookie") or ""
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % data)
        m = CODE.search(data)
        if MODE == "vuln" and "page=php://input%00" in cookie and m:
            return self._send(200, "<html><body>NOCTIS%d</body></html>" % (int(m.group(1)) * int(m.group(2))))
        self._send(200, "<html><body>PHP Speedy</body></html>")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
