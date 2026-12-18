#!/usr/bin/env python3
"""Blue Coat ProxySG management console mock (no CVE).

GET /Secure/Local/console/logout.htm

BCP_MODE
  vuln     the logout page carries the Blue Coat Systems  - Logout title
  patched  the console is not served (404)
  echo     every path returns the logout page (control must suppress it)
  partial  200 page with another title (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("BCP_MODE", "patched")
PAGE = "<html><head><title>Blue Coat Systems  - Logout</title></head><body><form>Login</form></body></html>"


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/Secure/Local/console/logout.htm":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
