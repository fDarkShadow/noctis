#!/usr/bin/env python3
"""Cisco/D-Link/Netgear platform.cgi unauthenticated file disclosure mock (no CVE).

PCG_MODE
  vuln      "Server: Embedded HTTP Server"; the login POST with a traversal thispage to etc/passwd returns a passwd listing
  patched   the POST never returns file content
  catchall  every POST returns a passwd listing (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PCG_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def server_version_string(self):
        return "Embedded HTTP Server"

    def version_string(self):
        return "Embedded HTTP Server"

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/scgi-bin/platform.cgi":
            return self._send(200, "<html><title>Netgear login</title></html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(n).decode(errors="replace")
        if self.path != "/scgi-bin/platform.cgi":
            return self._send(404, "Not found")
        if MODE == "catchall":
            return self._send(200, PASSWD)
        if MODE == "vuln" and "thispage=../../../../../../../../../../etc/passwd%00.htm" in data:
            return self._send(200, PASSWD)
        self._send(200, "<html>login failed</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
