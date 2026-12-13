#!/usr/bin/env python3
"""inserter.cgi file inclusion mock (no CVE).

GET <dir>/inserter.cgi?/<absolute path>   (dir: "", /cgi-bin, /cgi)

INSERTER_MODE
  vuln     /etc/passwd is printed, other files give a blank page
  patched  the query is ignored: blank page
  blanket  honeypot: every inserter.cgi request prints the password file
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("INSERTER_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/false\n"
BASES = ("/cgi-bin", "/cgi")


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
        if path != "/inserter.cgi":
            return self._send(404, "Not found")
        if MODE == "blanket" or (MODE == "vuln" and u.query == "/etc/passwd"):
            return self._send(200, "<pre>" + PASSWD + "</pre>")
        self._send(200, "<html><body>inserter</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
