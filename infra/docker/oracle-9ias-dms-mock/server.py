#!/usr/bin/env python3
"""Oracle 9iAS Dynamic Monitoring Services mock (CVE-2002-0563).

DMS_MODE:
  vuln     /dms0 serves the DMS metrics dump to anyone
  patched  /dms0 is forbidden (403)
  echo     reflector: any path returns a page quoting the request path
           (including the text "DMSDUMP version"); no finding expected
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DMS_MODE", "patched")

DUMP = (
    "DMSDUMP version = 2.0\n"
    "host:server.example.com\n"
    "/HTTP_Server/Module:mod_oprocmgr\n"
    "  childProcesses:3\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Oracle9iAS/9.0.2 Oracle HTTP Server")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "echo":
            self._send(200, "<html><body>DMSDUMP version " + path + "</body></html>")
        elif path == "/dms0":
            if MODE == "vuln":
                self._send(200, DUMP, "text/plain")
            else:
                self._send(403, "<html><body><h1>Forbidden</h1></body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
