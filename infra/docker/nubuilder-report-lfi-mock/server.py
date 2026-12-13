#!/usr/bin/env python3
"""nuBuilder mock — /nubuilder/productionnu2/report.php?StartingDirectory=<traversal> local file inclusion.

NUBREP_MODE:
  vuln     the traversal to /etc/passwd returns the passwd content, other files 404
  patched  report.php answers 404 to any StartingDirectory
  always   report.php returns passwd content for any request (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("NUBREP_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"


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
        u = urlsplit(self.path)
        q = unquote(u.query)
        if u.path == "/nubuilder/productionnu2/report.php":
            if "StartingDirectory=" not in q:
                return self._send(200, "<html><body>nuBuilder report</body></html>")
            if MODE == "always":
                return self._send(200, PASSWD)
            if MODE == "vuln" and q.startswith("StartingDirectory=") and q.rstrip("\x00").endswith("/etc/passwd"):
                return self._send(200, PASSWD)
            return self._send(404, "No such file")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
