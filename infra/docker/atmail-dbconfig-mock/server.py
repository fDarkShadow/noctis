#!/usr/bin/env python3
# Mock for the Atmail config/dbconfig.ini disclosure.
#
# ATMAIL_MODE
#   vuln    : config/dbconfig.ini is served.
#   patched : the config directory answers 403.
#   partial : a 200 file without the credential keys (only the adapter).
#   any     : every path answers 200 with a generic page.
# ATMAIL_DIR  install folder, default "" (web root); other paths answer 404 (any answers everywhere).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ATMAIL_MODE", "patched")
DIR = os.environ.get("ATMAIL_DIR", "")
INI = "[production]\ndatabase.adapter = pdo_mysql\ndatabase.params.host = localhost\ndatabase.params.username = root\ndatabase.params.password = placeholder\ndatabase.params.dbname = atmail\n"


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
        if MODE == "any":
            return self._send(200, "<html><body>Welcome</body></html>")
        if urlsplit(self.path).path != DIR + "/config/dbconfig.ini":
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, INI)
        if MODE == "partial":
            return self._send(200, "[production]\ndatabase.adapter = pdo_mysql\n")
        self._send(403, "Forbidden")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
