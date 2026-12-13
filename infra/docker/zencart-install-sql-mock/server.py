#!/usr/bin/env python3
"""Zen Cart zc_install SQL script mock. ZCI_MODE: vuln (script served) | patched (installer folder removed, 404).
ZCI_ECHO=1: every .sql path under zc_install/sql answers the script (absent-name control suppresses it).
ZCI_DIR: install folder (default /zencart)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

VULN = os.environ.get("ZCI_MODE", "patched") == "vuln"
ECHO = os.environ.get("ZCI_ECHO", "") == "1"
DIR = os.environ.get("ZCI_DIR", "/zencart")
SQL = "# Zen Cart SQL Load\n# \nDROP TABLE IF EXISTS customers;\nCREATE TABLE customers (\n  customers_id int(11) NOT NULL auto_increment,\n  PRIMARY KEY (customers_id)\n);\nCREATE TABLE admin (\n  admin_name varchar(32) NOT NULL\n);\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if ECHO and p.startswith(DIR + "/zc_install/sql/"):
            return self._send(200, SQL)
        if VULN and p == DIR + "/zc_install/sql/mysql_zencart.sql":
            return self._send(200, SQL)
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
