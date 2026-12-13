#!/usr/bin/env python3
# Mock for CVE-2011-3822 — XOOPS 2.5.0 modules/system/xoops_version.php: requested
# directly, the script fails on the missing XoopsLists class and PHP (display_errors on)
# prints the fatal error with the server-side path.
#
# XOOPS_MODE
#   vuln    : the script prints the fatal error (200); other URLs 404.
#   patched : the script answers an empty 200 page, no error text.
#   blanket : prints the same error text for EVERY URL — the random-name control must
#             keep it from being reported.
# XOOPS_DIR
#   install folder, default "/xoops" ("" = web root).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("XOOPS_MODE", "patched")
DIR = os.environ.get("XOOPS_DIR", "/xoops")
SCRIPT = DIR + "/modules/system/xoops_version.php"
ROOT = "/var/www/html" + DIR


def error():
    return (
        "<br />\n<b>Fatal error</b>:  Class 'XoopsLists' not found in "
        "<b>%s/modules/system/xoops_version.php</b> on line <b>412</b><br />\n" % ROOT
    )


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
        path = urlsplit(self.path).path
        if MODE == "blanket":
            self._send(200, error())
        elif path == SCRIPT and MODE == "vuln":
            self._send(200, error())
        elif path == SCRIPT:
            self._send(200, "")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
