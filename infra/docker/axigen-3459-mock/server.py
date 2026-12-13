#!/usr/bin/env python3
# Mock for CVE-2010-3459 / CVE-2010-3460 — Axigen Webmail "..\" traversal.
#
# AXIGEN_MODE
#   vuln    : Axigen-Webmail; a request whose path climbs with %5c out of the
#             webmail directory to run/axigen.cfg serves the configuration.
#   patched : the same request answers 404.
#   blanket : Axigen-Webmail answering every path with configuration-looking
#             text — the absent-file control must suppress it.
#   other   : same traversal on a server that is not Axigen-Webmail.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("AXIGEN_MODE", "patched")
SERVER = "Axigen-Webmail" if MODE != "other" else "Apache/2.2.15"

CFG = (
    "Server {\r\n  fileName = axigen.cfg\r\n  sslRandomFile = /var/opt/axigen/run/random\r\n"
    "  listeners = ( imap, smtp, webmail )\r\n}\r\n"
)
INDEX = "<html><head><title>Axigen Webmail</title></head><body>Login</body></html>\r\n"
NOT_FOUND = "<html><head><title>404 Not Found</title></head><body>Not Found</body></html>\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path.split("?", 1)[0]).replace("\\", "/")
        if MODE == "blanket":
            return self._send(200, CFG, "text/plain")
        if path in ("/", "/index.html"):
            return self._send(200, INDEX)
        if MODE in ("vuln", "other") and path == "/../../run/axigen.cfg":
            return self._send(200, CFG, "text/plain")
        return self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
