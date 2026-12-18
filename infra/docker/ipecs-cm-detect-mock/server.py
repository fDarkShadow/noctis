#!/usr/bin/env python3
"""iPECS (Ericsson-LG) CM web interface detected mock (no CVE).

IPECS_CM_MODE
  vuln     /ipecs-cm/admin/ redirects to loginFrm.jsp, which carries the markers
  direct   /ipecs-cm/admin/ itself carries the markers (no redirect)
  patched  nothing answers (404)
  echo     every path answers with the login page (honeypot; the control must suppress it)
  partial  login page carrying a single marker only (FP guard: needs two)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("IPECS_CM_MODE", "patched")
LOGIN = (
    "<html><head><title>iPECS-CM Login</title>"
    '<script src="/ipecs-cm/admin/loginScript.jsp"></script></head>'
    '<body><img src="/ipecs-cm/images/progress.gif"></body></html>'
)
ONE = "<html><head><title>iPECS-CM Login</title></head><body>Welcome</body></html>"
LOGIN_URL = "/ipecs-cm/admin/loginFrm.jsp"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, LOGIN)
        if MODE == "vuln":
            if path == "/ipecs-cm/admin/":
                return self._send(302, "", {"Location": LOGIN_URL})
            if path == LOGIN_URL:
                return self._send(200, LOGIN)
        if MODE == "direct" and path == "/ipecs-cm/admin/":
            return self._send(200, LOGIN)
        if MODE == "partial":
            if path == "/ipecs-cm/admin/":
                return self._send(302, "", {"Location": LOGIN_URL})
            if path == LOGIN_URL:
                return self._send(200, ONE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
