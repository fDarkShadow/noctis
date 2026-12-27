#!/usr/bin/env python3
"""EasyDiscuss for Joomla manifest mock (vuln: 5.0.20, patched: 5.0.21).

EASYDISCUSS_MODE: vuln, patched, subdir (vulnerable under /joomla), old (below the affected range),
other (another component's manifest), catchall (200 page for anything).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EASYDISCUSS_MODE", "patched")
PATH = "/administrator/components/com_easydiscuss/easydiscuss.xml"
VERSIONS = {"vuln": "5.0.20", "subdir": "5.0.20", "patched": "5.0.21", "old": "0.9.0", "other": "1.0.1"}


class Handler(BaseHTTPRequestHandler):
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
        prefix = "/joomla" if MODE == "subdir" else ""
        if MODE == "catchall":
            self._send(200, "<html><body><version>5.0.20</version></body></html>")
        elif self.path == prefix + PATH:
            name = "com_other" if MODE == "other" else "EasyDiscuss"
            self._send(200, '<?xml version="1.0"?>\n<extension type="component" method="upgrade">\n<name>%s</name>\n<version>%s</version>\n</extension>\n' % (name, VERSIONS[MODE]), "text/xml")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
