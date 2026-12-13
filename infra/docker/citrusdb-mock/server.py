#!/usr/bin/env python3
# Mock for CVE-2005-0229 — CitrusDB credit card batch file newfile.txt.
#
# CITRUSDB_MODE
#   vuln    : <CITRUSDB_DIR>/newfile.txt returns the CSV batch (default dir /io).
#   patched : newfile.txt is gone (404).
#   blanket : every URL returns the CSV content.
# CITRUSDB_DIR
#   Directory holding the file, default "/io" ("" = web root).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CITRUSDB_MODE", "patched")
DIR = os.environ.get("CITRUSDB_DIR", "/io")

# Fake test data, not real card numbers.
BATCH = (
    '"CHARGE","1","Test Customer","4111111111111111","0129","10.00"\n'
    '"CHARGE","2","Other Customer","4000000000000002","0130","25.50"\n'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "blanket":
            self._send(200, BATCH)
        elif MODE == "vuln" and path == DIR + "/newfile.txt":
            self._send(200, BATCH)
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>", "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
