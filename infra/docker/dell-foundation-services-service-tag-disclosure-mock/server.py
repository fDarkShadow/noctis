#!/usr/bin/env python3
"""Dell Foundation Services service tag disclosure mock.

DFS_MODE:
  vuln     the ServiceTag method returns the tag as a JSON string
  patched  the REST API answers 404 to every request
  echo     honeypot: every path (root included) returns a JSON string
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DFS_MODE", "patched")
PREFIX = "/Dell%20Foundation%20Services/eDell/IeDellCapabilitiesApi/REST/"


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-HTTPAPI/2.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=us-ascii"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "echo":
            return self._send(200, '"ABC1234"', "application/json; charset=utf-8")
        if MODE == "vuln" and p == PREFIX + "ServiceTag":
            return self._send(200, '"ABC1234"', "application/json; charset=utf-8")
        self._send(404, "<HTML><HEAD><TITLE>Not Found</TITLE></HEAD><BODY>Not Found</BODY></HTML>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
