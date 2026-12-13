#!/usr/bin/env python3
"""phpShop cartAdd mock. PHPSHOP_MODE: vuln (a lone quote in product_id prints the failed query), patched (quotes
handled), always (SQL error for every product_id -> the control request suppresses the finding).
PHPSHOP_DIR: directory of the app (default "", e.g. /shop)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

MODE = os.environ.get("PHPSHOP_MODE", "patched")
APPDIR = os.environ.get("PHPSHOP_DIR", "")
ERR = (b"<html><body>Warning: You have an error in your SQL syntax near ''' at line 1 - query: "
       b"SELECT * FROM item_enquiry_details WHERE auth=a</body></html>")
OK = b"<html><body>Cart updated</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path != APPDIR + "/":
            return self._send(404, b"Not found")
        pid = parse_qs(u.query).get("product_id", [""])[0]
        lone = pid.count("'") % 2 == 1
        if MODE == "always" or (MODE == "vuln" and lone):
            return self._send(200, ERR)
        self._send(200, OK)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
