#!/usr/bin/env python3
"""IIS Content-Location private IP leak mock (CVE-2000-0649).

IIS0649_MODE:
  vuln     a request without Host header for /images (a directory) gets a 302 whose Content-Location and
           Location headers carry the internal address 10.1.2.3 (the IIS 4/5 behaviour); other paths answer 404
  patched  same paths, headers built from the public host name / no internal address
  server   leak-looking text only in banner headers (Server: Oracle-Application-Server-10g/10.1.2.0.2 and
           X-Powered-By: foo/10.0.0.1): must stay clean
  self     the Content-Location carries a public address (8.8.8.8), not a private one: must stay clean
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("IIS0649_MODE", "patched")
INTERNAL = "10.1.2.3"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _reply(self, code, headers, body=b""):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        host = self.headers.get("Host")
        if MODE == "server":
            self._reply(200, [("Server", "Oracle-Application-Server-10g/10.1.2.0.2"),
                              ("X-Powered-By", "foo/10.0.0.1"), ("Content-Type", "text/html")], b"<html>ok</html>")
            return
        if self.path != "/images":
            self._reply(404, [("Content-Type", "text/html")], b"<html>Not Found</html>")
            return
        if MODE == "vuln" and not host:
            self._reply(302, [("Content-Location", "http://%s/images/index.htm" % INTERNAL),
                              ("Location", "http://%s/images/" % INTERNAL), ("Content-Type", "text/html")], b"")
        elif MODE == "self":
            self._reply(302, [("Content-Location", "http://8.8.8.8/images/index.htm")], b"")
        else:
            self._reply(302, [("Content-Location", "http://%s/images/index.htm" % (host or "www.example.com"))], b"")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
