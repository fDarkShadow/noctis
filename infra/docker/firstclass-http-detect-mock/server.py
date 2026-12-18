#!/usr/bin/env python3
"""OpenText FirstClass server detection mock (no CVE).

GET /

FIRSTCLASS_MODE
  vuln     Server: FirstClass/12.1
  ctx      Server: FirstClass (no version)
  patched  Server: Apache/2.4.57
  echo     Server: Foo/1.0 plus a body that mentions FirstClass (must not be reported)
  partial  X-Powered-By: FirstClass only, no Server header
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FIRSTCLASS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return ""

    def _send(self, server, body="<html>ok</html>", extra=None):
        body = body.encode()
        self.send_response(200)
        if server:
            self.send_header("Server", server)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "vuln":
            return self._send("FirstClass/12.1")
        if MODE == "ctx":
            return self._send("FirstClass")
        if MODE == "echo":
            return self._send("Foo/1.0", "<html>FirstClass login</html>")
        if MODE == "partial":
            return self._send(None, extra={"X-Powered-By": "FirstClass"})
        self._send("Apache/2.4.57")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
