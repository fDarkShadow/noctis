#!/usr/bin/env python3
"""Dell PowerProtect Data Domain System Manager web interface mock (no CVE).

DDP_MODE
  vuln        / redirect page + /ddem/login/ login page naming the product
  vuln_login  / is unrelated, only /ddem/login/ names the product (company JSON variant)
  patched     another product
  echo        every path returns the root redirect page (control must suppress it)
  partial     the title alone on /, without the redirect text, and an unrelated login page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DDP_MODE", "patched")
ROOT = ("<html><head><title>PowerProtect DD System Manager</title></head><body>"
        "Redirecting to PowerProtect DD System Manager</body></html>")
LOGIN = ("<html><head><title>DD System Manager</title></head><body><script>"
         "var cfg = {\"appVersion\": \"7.10.1.20-1056789\"};</script></body></html>")
LOGIN_JSON = ("<html><body><h1>DD System Manager Login</h1><script>var cfg = "
              "{\"companyName\":\"Data Domain\",\"appVersion\":\"7.7.4.0-1\"};</script></body></html>")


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
            return self._send(200, ROOT)
        if MODE == "vuln":
            if path == "/":
                return self._send(200, ROOT)
            if path == "/ddem/login/":
                return self._send(200, LOGIN)
        elif MODE == "vuln_login":
            if path == "/ddem/login/":
                return self._send(200, LOGIN_JSON)
            if path == "/":
                return self._send(200, "<html><body>Welcome</body></html>")
        elif MODE == "partial":
            if path == "/":
                return self._send(200, "<html><head><title>PowerProtect DD System Manager</title></head></html>")
            if path == "/ddem/login/":
                return self._send(200, "<html><body>Login</body></html>")
        elif path == "/":
            return self._send(200, "<html><body>Router</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
