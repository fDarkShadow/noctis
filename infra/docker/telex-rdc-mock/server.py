#!/usr/bin/env python3
"""Telex RDC Server REST API mock.

RDC_MODE:
  vuln     resources list returned without a login
  patched  resources list needs a login
  catchall every path answers 200 with the resources list
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RDC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        listing = '{"RESOURCES": [{"RESOURCE_NAME":"USER.png"}]}'
        denied = '{"MESSAGE":"Request rejected due to missing authentication."}'
        if path == "/config/env.js":
            self._send(200, 'let properties = { branding:{ "default":{ companyName:"Telex", productName:"RDC" }}}', "application/javascript")
        elif MODE == "catchall":
            self._send(200, listing, "application/json")
        elif path == "/api/v1/config/clients":
            self._send(401, denied, "application/json")
        elif path == "/api/v1/resources" and MODE == "vuln":
            self._send(200, listing, "application/json")
        elif path == "/api/v1/resources":
            self._send(401, denied, "application/json")
        else:
            self._send(404, "<html><title>Not Found</title></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
