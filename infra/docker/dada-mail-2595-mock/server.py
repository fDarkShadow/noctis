#!/usr/bin/env python3
"""Dada Mail mail.cgi footer mock (CVE-2005-2595).

DADAMAIL2595_MODE:
  vuln     /cgi-bin/dada/mail.cgi footer says "Dada Mail 2.9"
  patched  footer says "Dada Mail 2.10.14"
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VERSION = "2.9" if os.environ.get("DADAMAIL2595_MODE", "patched") == "vuln" else "2.10.14"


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
        if urlsplit(self.path).path == "/cgi-bin/dada/mail.cgi":
            self._send(200, '<html><body><h1>Mailing lists</h1><p>Powered by <a href="http://mojo.skazat.com/">'
                            'Dada Mail %s</a></p></body></html>' % VERSION)
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
