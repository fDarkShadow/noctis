#!/usr/bin/env python3
"""Freeway 1.5 Alpha last_product.php path disclosure mock (CVE-2011-3739).

FREEWAY_MODE=vuln      box script prints the PHP parse error with the script path.
FREEWAY_MODE=patched   box script answers 404 (admin login page still served).
FREEWAY_MODE=reflect   any path is echoed back, login page carries the title (no real error text).
FREEWAY_MODE=notitle   vulnerable error text, but the admin login page lacks the Freeway title.
FREEWAY_DIR            install folder (default /freeway; "" = web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FREEWAY_MODE", "patched")
DIR = os.environ.get("FREEWAY_DIR", "/freeway")
ERR = ("<br />\n<b>Parse error</b>:  syntax error, unexpected T_STRING in "
       "<b>/var/www/html%s/templates/Freeway/boxes/last_product.php</b> on line 12<br />\n")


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
        path = self.path.split("?")[0]
        if path == DIR + "/admin/login.php":
            title = "Admin" if MODE == "notitle" else "Freeway"
            self._send(200, "<html><head><title>%s</title></head><body>login</body></html>" % title)
        elif MODE == "reflect":
            self._send(200, "<html>you requested %s</html>" % path)
        elif MODE in ("vuln", "notitle") and path == DIR + "/templates/Freeway/boxes/last_product.php":
            self._send(200, ERR % DIR)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
