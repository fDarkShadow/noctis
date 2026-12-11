#!/usr/bin/env python3
# Mock for CVE-2009-4535 — Mongoose 2.8 trailing-slash PHP source disclosure.
#
# MONGOOSE_MODE
#   vuln    : /index.php runs (HTML output); /index.php/ returns the PHP source as text/plain.
#   patched : /index.php/ answers 404.
#   blanket : every path returns raw PHP source as text/plain — the control must suppress it.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MONGOOSE_MODE", "patched")
SRC = "<?php\n$db_pass = 'secret';\necho 'hello';\n?>\n"
HTML = "<html><body>hello</body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Mongoose/2.8"

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "blanket":
            return self._send(200, SRC, "text/plain")
        if path == "/index.php":
            return self._send(200, HTML)
        if MODE == "vuln" and path == "/index.php/":
            return self._send(200, SRC, "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
