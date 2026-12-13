#!/usr/bin/env python3
# Mock for CVE-2013-7097 — eduTrac installer/overview.php showmask directory traversal.
#
# EDUTRAC_MODE
#   vuln    : /installer/overview.php?step=writeconfig&showmask=<path> returns the file when it exists.
#   patched : showmask is not used to read files.
#   blanket : a tarpit that returns the config file for every overview.php request.
# EDUTRAC_BRAND
#   "eduTrac" (default); "other" simulates another application with the same flaw
#   (the feed's front-page gate must keep it from being reported).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EDUTRAC_MODE", "patched")
BRAND = os.environ.get("EDUTRAC_BRAND", "eduTrac")

CONFIG = (
    "<?php\n"
    "define('DB_HOST', 'localhost');\n"
    "define('DB_USER', 'edutrac');\n"
    "define('DB_PASS', 'S3cretMockPw');\n"
    "define('DB_NAME', 'edutrac');\n"
)
FILES = {"../../eduTrac/Config/constants.php": CONFIG}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/index.php":
            who = "eduTrac" if BRAND == "eduTrac" else "SchoolSuite"
            self._send(200, "<html><body>Login<div class=\"footer\">Powered by %s</div></body></html>" % who)
            return
        if url.path == "/installer/overview.php":
            mask = parse_qs(url.query).get("showmask", [""])[0]
            if MODE == "blanket":
                self._send(200, "<pre>" + CONFIG + "</pre>")
            elif MODE == "vuln" and mask in FILES:
                self._send(200, "<pre>" + FILES[mask] + "</pre>")
            else:
                self._send(200, "<html><body>Installer overview</body></html>")
            return
        self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
