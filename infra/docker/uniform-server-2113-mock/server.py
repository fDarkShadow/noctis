#!/usr/bin/env python3
"""The Uniform Server start page mock (CVE-2010-2113).

US_MODE: vuln -> heading "The Uniform Server <br /> 5.6.5"; patched -> "6.0.0"; echo -> a generic page without the heading
US_VERSION: overrides the version shown (vuln/patched modes), e.g. "5.5.1" or "5.6.6"
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("US_MODE", "patched")
VERSION = os.environ.get("US_VERSION", "5.6.5" if MODE == "vuln" else "6.0.0")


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
        path = urlsplit(self.path).path
        if path not in ("/", "/index.php"):
            self._send(404, "<html><body>Not Found</body></html>")
        elif MODE == "echo":
            self._send(200, "<html><body><p>Welcome to my server.</p></body></html>")
        else:
            self._send(200, (
                '<html><head><title>The Uniform Server</title></head><body><div id="header">'
                '<p style=" font-size:24px; margin: 0px; padding-top:10px">\n    The Uniform Server <br />\n'
                '    %s\n    </p></div><div id="divider">Developed By The Uniform Server Development Team</div>'
                '</body></html>' % VERSION))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
