#!/usr/bin/env python3
"""LevelFour Storefront backup.php mock. LFS_MODE: vuln (true condition dumps the database) | patched (403) |
echo (every path answers the dump -> the false-condition control suppresses it). LFS_DIR: install folder, default /blog."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("LFS_MODE", "patched")
DIR = os.environ.get("LFS_DIR", "/blog")
PATH = DIR + "/wp-content/plugins/levelfourstorefront/scripts/administration/backup.php"
DUMP = "DROP TABLE IF EXISTS `lfs_clients`;\nCREATE TABLE `lfs_clients` (`ClientID` int);\nINSERT INTO `lfs_clients` VALUES (1);\n"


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
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, DUMP)
        if u.path != PATH:
            return self._send(404, "Not found")
        if MODE != "vuln":
            return self._send(403, "Forbidden")
        req = (parse_qs(u.query).get("reqID") or [""])[0]
        # "1' or 1='1" is true; "0' and 1='2" is false
        self._send(200, DUMP if " or 1='1" in req else "")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
