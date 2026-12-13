#!/usr/bin/env python3
"""OpenCart index.php route local file inclusion mock (no CVE).

OPENCART_LFI_MODE
  vuln     route=..%5C(x9)etc/passwd%00 prints the password file, other files give the home page
  patched  the route is validated: home page
  blanket  honeypot: any route containing etc/ prints the password file
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("OPENCART_LFI_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/false\n"
BASES = ("/opencart", "/shop")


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
        u = urlsplit(self.path)
        path = u.path
        for b in BASES:
            if path.startswith(b + "/"):
                path = path[len(b):]
        if path != "/index.php":
            return self._send(404, "Not found")
        q = u.query
        if MODE == "blanket" and "etc" in q:
            return self._send(200, "<pre>" + PASSWD + "</pre>")
        if MODE == "vuln" and q.startswith("route=..%5C") and q.endswith("etc/passwd%00"):
            return self._send(200, "<pre>" + PASSWD + "</pre>")
        self._send(200, "<html><body>Your Store</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
