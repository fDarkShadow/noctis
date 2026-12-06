#!/usr/bin/env python3
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("GESTIOIP_MODE", "patched") == "vuln"
VERSION = "3.0" if VULN_MODE else "3.5.7"
AUTH = "Basic " + base64.b64encode(b"gipadmin:").decode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] in ("/gestioip/", "/gestioip/index.cgi"):
            if self.headers.get("Authorization") != AUTH:
                self._send(401, "401 Authorization Required",
                           {"WWW-Authenticate": 'Basic realm="GestioIP"'})
            else:
                self._send(200, "<html><body><h1>IP address management</h1>"
                                "<p class=\"foot\">GestioIP %s</p></body></html>" % VERSION)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
