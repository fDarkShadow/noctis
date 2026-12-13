#!/usr/bin/env python3
"""ownCloud data directory mock. OCD_MODE: vuln (data/ files served) | patched (404) | echo (every path under the
folder serves a log line -> the absent-file control suppresses it). OCD_DIR: install folder (default /owncloud);
OCD_FILE: which data file is served in vuln mode (default owncloud.log)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OCD_MODE", "patched")
DIR = os.environ.get("OCD_DIR", "/owncloud")
FILE = os.environ.get("OCD_FILE", "owncloud.log")
FILES = {
    "htaccesstest.txt": "This is used for testing whether htaccess is working",
    "owncloud.log": '{"reqId":"abc123","level":2,"time":"2016-01-01","app":"core","message":"x"}\n',
    "nextcloud.log": '{"reqId":"abc123","level":2,"time":"2016-01-01","app":"core","message":"x"}\n',
    "owncloud.db": "SQLite format 3\x00 binary",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "echo" and p.startswith(DIR + "/data/"):
            return self._send(200, FILES["owncloud.log"])
        pre = DIR + "/data/"
        if MODE == "vuln" and p.startswith(pre) and p[len(pre):] == FILE:
            return self._send(200, FILES[FILE])
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
