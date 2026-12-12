#!/usr/bin/env python3
# Mock for Mollify <= 1.6: reflected cross-site scripting in the confirm
# parameter of backend/plugin/Registration/index.php (CVE-2010-3462).
#
# MOLLIFY_MODE
#   vuln      : the Confirmation page prints confirm as received.
#   patched   : same page, confirm is HTML-escaped.
#   reflector : not Mollify - every *.php path, existing or not, prints all its
#               parameters unescaped (must not be reported thanks to the
#               feed's absent-script control).
# MOLLIFY_DIR application folder (default /mollify, empty = web root).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MOLLIFY_MODE", "patched")
DIR = os.environ.get("MOLLIFY_DIR", "/mollify")
PAGE_PATH = DIR + "/backend/plugin/Registration/index.php"
PAGE = """<html>
<head><title>Mollify Registration</title></head>
<body>
<h1>Confirmation</h1>
<p>Registration confirmation: {x}</p>
</body>
</html>
"""
NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.9"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "reflector":
            if parts.path.endswith(".php"):
                self._send(200, "<html><body>Confirmation: " + " ".join(params.values()) + "</body></html>")
            else:
                self._send(404, NOT_FOUND)
            return
        if parts.path == PAGE_PATH:
            x = params.get("confirm", "")
            self._send(200, PAGE.format(x=x if MODE == "vuln" else html.escape(x)))
            return
        self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
