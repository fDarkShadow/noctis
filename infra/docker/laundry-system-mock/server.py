#!/usr/bin/env python3
"""Mock of code-projects Laundry System 1.0 for CVE-2025-5906.

LAUNDRY_MODE  "vuln" /data/ answers without a session, "patched" redirects to the login,
              "subdir" vulnerable under /Laundry, "catchall" the same table on every path,
              "other" another product with the same /data/ reply
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LAUNDRY_MODE", "patched")
BASE = "/Laundry" if MODE == "subdir" else ""
NAME = "Shop" if MODE == "other" else "Laundry System"
LOGIN = "<html><body><h1>Login - %s</h1></body></html>" % NAME
TABLE = ('<br />\n<table id="myTable-type"><thead><tr><th>Laundry Type Description</th>'
         "<th>Price / Kg</th></tr></thead><tbody></tbody></table>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, location=None):
        data = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catchall":
            self._send(200, LOGIN + TABLE)
        elif self.path == BASE + "/":
            self._send(200, LOGIN)
        elif self.path == BASE + "/data/all_types.php":
            if MODE == "patched":
                self._send(302, "", BASE + "/index.php")
            else:
                self._send(200, TABLE)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
