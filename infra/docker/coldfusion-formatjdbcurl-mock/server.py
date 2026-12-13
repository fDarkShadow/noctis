#!/usr/bin/env python3
# Mock for the ColdFusion /CFIDE/adminapi/_datasource/formatjdbcurl.cfm error page (path disclosure).
#
# CF_MODE
#   vuln    : the page answers an error page with the install path.
#   patched : the page is not reachable (404).
#   nopath  : error page with the ColdFusion text but no file path.
#   pathonly: a page quoting a path but without the ColdFusion error text.
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CF_MODE", "patched")
PAGE = "/CFIDE/adminapi/_datasource/formatjdbcurl.cfm"
PATH = "C:\\ColdFusion9\\wwwroot\\CFIDE\\adminapi\\_datasource\\formatjdbcurl.cfm"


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
        if urlsplit(self.path).path != PAGE or MODE == "patched":
            return self._send(404, "<html><body>File not found</body></html>")
        if MODE == "vuln":
            return self._send(500, "<html><body><h1>Error Occurred While Processing Request</h1>"
                              "<p>Unable to display error's location in a CFML template.</p>"
                              "<p>The error occurred in " + PATH + ": line 5</p></body></html>")
        if MODE == "nopath":
            return self._send(500, "<html><body><p>Unable to display error's location in a CFML template.</p></body></html>")
        self._send(500, "<html><body><p>Debug: " + PATH + "</p></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
