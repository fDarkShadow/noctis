#!/usr/bin/env python3
"""School ERP Pro mock (CVE-2020-37088, student_staff/download.php file read).

SCHOOL_MODE  vuln      document=../includes/constants.inc.php returns the application constants
             subdir    same, application under /school_erp
             patched   download.php refuses paths
             catchall  every request returns the constants
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SCHOOL_MODE", "patched")
PREFIX = "/school_erp" if MODE == "subdir" else ""
CONSTANTS = """<?php

  define('DB_SERVER', 'localhost');
  define('DB_SERVER_USERNAME', 'noctis');
  define('DB_SERVER_PASSWORD', 'noctis-mock');
  define('DB_DATABASE', 'school');
?>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/force-download"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, CONSTANTS)
        if url.path != PREFIX + "/student_staff/download.php":
            return self._send(404, "Not found", "text/plain")
        document = parse_qs(url.query).get("document", [""])[0]
        if MODE == "patched":
            return self._send(403, "Access denied", "text/plain")
        self._send(200, CONSTANTS if document == "../includes/constants.inc.php" else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
