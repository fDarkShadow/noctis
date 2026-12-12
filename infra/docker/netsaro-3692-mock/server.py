#!/usr/bin/env python3
"""NetSaro Enterprise Messenger Server root document mock (CVE-2011-3692 / CVE-2011-3693).

NETSARO3692_MODE: vuln (version 2.1) or patched (version 2.2); NETSARO3692_VERSION overrides the version;
NETSARO3692_PRODUCT=other serves a generic XML document without the NetSaro element.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NETSARO3692_MODE", "patched")
VERSION = os.environ.get("NETSARO3692_VERSION", "2.1" if MODE == "vuln" else "2.2")
OTHER = os.environ.get("NETSARO3692_PRODUCT") == "other"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/":
            self._send(404, "<html><body>Not Found</body></html>", "text/html")
        elif OTHER:
            self._send(200, '<?xml version="1.0"?><Other version="%s"></Other>' % VERSION)
        else:
            self._send(200, '<?xml version="1.0"?><NetSaroEnterpriseMessenger name="srv" version="%s"></NetSaroEnterpriseMessenger>' % VERSION)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
