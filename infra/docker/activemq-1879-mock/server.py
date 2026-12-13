#!/usr/bin/env python3
"""Apache ActiveMQ web console mock (CVE-2013-1879 / CVE-2013-1880: version below 5.9.0).

ACTIVEMQ1879_MODE:
  vuln     /admin/index.jsp shows version 5.8.0
  patched  /admin/index.jsp shows version 5.9.0
  auth     /admin/index.jsp answers 401 (console behind a login)
  other    /admin/index.jsp is not an ActiveMQ page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ACTIVEMQ1879_MODE", "patched")
VERSION = {"vuln": "5.8.0", "patched": "5.9.0"}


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
        if self.path != "/admin/index.jsp":
            self._send(404, "Not found")
        elif MODE == "auth":
            self._send(401, "Unauthorized")
        elif MODE == "other":
            self._send(200, "<html><body><h1>Welcome</h1><p>Version 5.8.0</p></body></html>")
        else:
            self._send(200, "<html><head><title>Apache ActiveMQ</title></head><body>"
                       "<h2>Welcome to the Apache ActiveMQ Console of <b>localhost</b></h2>"
                       "<table><tr><td class=\"label\">Name</td><td>localhost</td></tr>"
                       "<tr><td class=\"label\">Version</td><td>%s</td></tr></table></body></html>" % VERSION[MODE])

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
