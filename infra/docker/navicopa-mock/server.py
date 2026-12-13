#!/usr/bin/env python3
# Mock for CVE-2009-4529 — NaviCOPA script source disclosure via a trailing %20.
#
# NAVICOPA_MODE
#   vuln    : NaviCOPA 3.01; /index.php is executed, but /index.php%20 returns
#             the script source.
#   patched : NaviCOPA 3.02; the %20 request is executed like the plain one.
#   banner  : NaviCOPA 3.01 banner, but no script exists (version-only match).
#   blanket : NaviCOPA 3.01 printing script source for every request (the
#             plain request is the control — nothing is reported).
#   other   : same disclosure behaviour behind an Apache banner (not NaviCOPA).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NAVICOPA_MODE", "patched")
if MODE == "other":
    SERVER = "Apache/2.2.15"
elif MODE == "patched":
    SERVER = "InterVations NaviCOPA Web Server/3.02"
else:
    SERVER = "InterVations NaviCOPA Web Server/3.01"

SOURCE = "<?php\n$db_pass = 'secret';\necho 'Hello';\n?>\n"
RENDERED = "<html><body>Hello</body></html>\n"
NOT_FOUND = "<html><body>404 Not Found</body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            return self._send(200, "<html><body>NaviCOPA</body></html>\n")
        if MODE == "blanket":
            return self._send(200, SOURCE, "text/plain")
        if MODE == "banner":
            return self._send(404, NOT_FOUND)
        if path == "/index.php":
            return self._send(200, RENDERED)
        if path == "/index.php%20":
            if MODE in ("vuln", "other"):
                return self._send(200, SOURCE, "text/plain")
            return self._send(200, RENDERED)
        return self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
