#!/usr/bin/env python3
"""BwPostman for Joomla manifest mock (vuln: 4.3.5, patched: 4.4.0).

BWPOSTMAN_MODE: vuln, patched, subdir (vulnerable under /joomla), old (below the affected range),
other (another component's manifest), catchall (200 page for anything).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BWPOSTMAN_MODE", "patched")
PATH = "/administrator/components/com_bwpostman/bwpostman.xml"
VERSIONS = {"vuln": "4.3.5", "subdir": "4.3.5", "patched": "4.4.0", "old": "1.9.9", "other": "4.0.0"}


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
            self._send(200, "<html><body><version>4.3.5</version></body></html>")
        elif self.path == prefix + PATH:
            name = "com_other" if MODE == "other" else "COM_BWPOSTMAN"
            self._send(200, '<?xml version="1.0"?>\n<extension type="component" method="upgrade">\n<name>%s</name>\n<version>%s</version>\n</extension>\n' % (name, VERSIONS[MODE]), "text/xml")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
