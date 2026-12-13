#!/usr/bin/env python3
"""GroupWise Web Access GWWEB.EXE HELP mock (CVE-1999-1005 / CVE-1999-1006).

GROUPWISE_HELP_MODE:
  vuln     GWWEB.EXE?HELP=<x> answers with the 'Could not find file SYS' error text
  patched  GWWEB.EXE rejects the HELP value with a generic error
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("GROUPWISE_HELP_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path in ("/GWWEB.EXE", "/GW5/GWWEB.EXE") and query.startswith("HELP="):
            if VULN:
                self._send(200, "<html><body>Could not find file SYS:\\WEBACC\\TEMPLATES\\ENGLISH\\HELP\\bad-request.htm</body></html>")
            else:
                self._send(400, "<html><body>Invalid request</body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
