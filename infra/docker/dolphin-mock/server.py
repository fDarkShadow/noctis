#!/usr/bin/env python3
# Mock for CVE-2011-3728 — Dolphin (BoonEx) <= 7.0.4 xmlrpc/BxDolXMLRPCProfileView.php:
# requested directly, the script fails in require_once() and PHP (display_errors on)
# prints the fatal error with the server-side path.
#
# DOLPHIN_MODE
#   vuln    : the script prints the require_once fatal error (200); other URLs 404.
#   patched : the script answers 403 / empty page, no error text.
#   blanket : prints the same error text for EVERY URL — the random-name control must
#             keep it from being reported.
# DOLPHIN_DIR
#   install folder, default "/dolphin" ("" = web root).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DOLPHIN_MODE", "patched")
DIR = os.environ.get("DOLPHIN_DIR", "/dolphin")
SCRIPT = DIR + "/xmlrpc/BxDolXMLRPCProfileView.php"
ROOT = "/var/www/html" + DIR


def error(path):
    return (
        "<br />\n<b>Fatal error</b>:  require_once() [<a href='function.require'>"
        "function.require</a>]: Failed opening required '%s/xmlrpc/inc/header.inc.php' "
        "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>3</b><br />\n"
        % (ROOT, ROOT + "/xmlrpc/BxDolXMLRPCProfileView.php")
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
            self._send(200, error(path))
        elif path == SCRIPT and MODE == "vuln":
            self._send(200, error(path))
        elif path == SCRIPT:
            self._send(200, "")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
