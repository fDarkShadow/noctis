#!/usr/bin/env python3
"""Pentaho Business Analytics mock — CVE-2015-6940.

PENTAHO6940_MODE:
  vuln     /pentaho/GetResource serves system/defaultUser.spring.properties (default passwords).
  patched  GetResource refuses system resources (404).
  other    not Pentaho: every path echoes the request URL raw (reflector, must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("PENTAHO6940_MODE", "patched")
PROPS = ("defaultAdminUserName=Admin\n"
         "defaultAdminUserPassword=NOCTISDUMMY\n"
         "defaultNonAdminUserName=Suzy\n"
         "defaultNonAdminUserPassword=NOCTISDUMMY\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, u.path + "?" + u.query, "text/html")
        if u.path == "/pentaho/GetResource" and MODE == "vuln":
            r = parse_qs(u.query).get("resource", [""])[0]
            if r == "system/defaultUser.spring.properties":
                return self._send(200, PROPS)
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
