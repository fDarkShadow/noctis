#!/usr/bin/env python3
"""Oracle 9iAS OJSP demo mock — /demo/ojspext/events/globals.jsa (CVE-2002-0562).

ORA9IAS_MODE:
  vuln     globals.jsa is served as raw source (event:application_OnStart)
  patched  the OJSP demos are removed (404)
  catchall any *.jsa path (even a random one) returns the marker text — a
           catch-all / echo server, not the flaw (no finding expected)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ORA9IAS_MODE", "patched")
SERVER = "Oracle9iAS/9.0.2 Oracle HTTP Server"
PAGE = "/demo/ojspext/events/globals.jsa"
SOURCE = """<%@ page language="java" %>
<event:application_OnStart>
  <% application.setAttribute("noctis", "demo"); %>
</event:application_OnStart>
<event:application_OnEnd>
</event:application_OnEnd>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", SERVER)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "vuln" and path == PAGE:
            self._send(200, SOURCE, "text/plain")
        elif MODE == "catchall" and path.endswith(".jsa"):
            self._send(200, SOURCE, "text/plain")
        elif path == "/":
            self._send(200, "<html><head><title>Oracle HTTP Server</title></head><body>Oracle9iAS</body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
