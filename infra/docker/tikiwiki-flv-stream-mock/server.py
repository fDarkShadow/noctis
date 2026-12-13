#!/usr/bin/env python3
"""Tiki flv_stream.php mock. TIKI_MODE: vuln (file=../../../db/local.php returns the configuration) | patched (404) |
echo (every request under the folder returns the configuration -> the absent-file control suppresses it).
TIKI_DIR: install folder (default /tiki)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("TIKI_MODE", "patched")
DIR = os.environ.get("TIKI_DIR", "/tiki")
CONF = "<?php\n$db_tiki='mysqli';\n$dbversion_tiki='15.0';\n$host_tiki='localhost';\n$user_tiki='tiki';\n$dbs_tiki='tikiwiki';\n"
PATH = DIR + "/vendor/player/flv/flv_stream.php"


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
        if MODE == "echo" and u.path.startswith(DIR + "/"):
            return self._send(200, CONF)
        if MODE == "vuln" and u.path == PATH:
            if parse_qs(u.query).get("file", [""])[0] == "../../../db/local.php":
                return self._send(200, CONF)
            return self._send(200, "")
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
