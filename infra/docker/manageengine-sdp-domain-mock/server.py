#!/usr/bin/env python3
"""ManageEngine ServiceDesk Plus AJaxDomainServlet user/domain enumeration mock.

MESDP_DOM_MODE:
  vuln     searchLocalAuthDomain&search=guest answers with the user-enumeration markers
  patched  the servlet redirects to the login form
  echo     honeypot: every path answers with the markers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MESDP_DOM_MODE", "patched")
BODY = '{"USER_PRESENT":"true","IN_SITE":"Guest","ADD_REQUESTER":"true"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, BODY)
        if self.path.startswith("/domainServlet/AJaxDomainServlet?action=searchLocalAuthDomain"):
            if MODE == "vuln":
                return self._send(200, BODY)
            return self._send(302, "", {"Location": "/j_security_check"})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
