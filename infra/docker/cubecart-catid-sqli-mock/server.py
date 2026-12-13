#!/usr/bin/env python3
"""CubeCart mock — /index.php?cat_id=<value> SQL injection with PHP warnings printed into the page.

CCCATID_MODE:
  vuln     a quote in cat_id prints the mysql_num_rows() / mysql_fetch_array() warnings, valid ids do not
  patched  cat_id is cast to an integer, no warning for any value
  always   every index.php request prints the warnings, no CubeCart brand (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("CCCATID_MODE", "patched")
WARN = ("<br /><b>Warning</b>: mysql_num_rows(): supplied argument is not a valid MySQL result resource in <b>index.php</b>"
        "<br /><b>Warning</b>: mysql_fetch_array(): supplied argument is not a valid MySQL result resource in <b>index.php</b>")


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
        u = urlsplit(self.path)
        if u.path != "/index.php":
            return self._send(404, "Not found")
        brand = "" if MODE == "always" else "Powered by CubeCart"
        cat = parse_qs(u.query).get("cat_id", [""])[0]
        warn = WARN if (MODE == "always" or (MODE == "vuln" and "'" in cat)) else ""
        self._send(200, "<html><body><h1>Store</h1>%s<div>%s</div></body></html>" % (warn, brand))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
