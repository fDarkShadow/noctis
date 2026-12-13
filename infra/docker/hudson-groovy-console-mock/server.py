#!/usr/bin/env python3
"""Hudson / Jenkins Groovy Script Console mock (HTTP 80 + HTTPS 443).

Env HUDSON_MODE: vuln = anonymous /script serves the Script Console; patched = 403.
HUDSON_FLAVOR: hudson (X-Hudson only, default) | jenkins (X-Hudson + X-Jenkins) | echo (every
path answers the console page, X-Hudson only).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("HUDSON_MODE", "patched") == "vuln"
FLAVOR = os.environ.get("HUDSON_FLAVOR", "hudson")

PAGE = ("<html><head><title>Hudson</title></head><body><h1>Script Console</h1>"
        "<p>Type in an arbitrary <a href='http://groovy.codehaus.org/'>Groovy script</a> "
        "and execute it on the server.</p><textarea name='script'></textarea></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Hudson", "1.395")
        if FLAVOR == "jenkins":
            self.send_header("X-Jenkins", "1.409")
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = self.path.split("?")[0]
        if VULN and FLAVOR == "echo":
            self._send(200, PAGE)
        elif VULN and path == "/script":
            self._send(200, PAGE)
        elif path == "/script":
            self._send(403, "<html><body>Authentication required</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
