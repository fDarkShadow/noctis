#!/usr/bin/env python3
"""Sophos XG Firewall user portal detection mock (no CVE).

GET /userportal/webpages/myaccount/login.jsp

XGUSR_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
  nojs_name  login page ok but the language script does not name the firewall (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("XGUSR_MODE", "patched")
JS = "var lang = {product: \"Sophos XG Firewall\"};"
PAGE = "<html><head><title>User Portal</title></head><body><script>Cyberoam.setContextPath(\"/userportal\");</script><script src=\"/javascript/lang/English/common.js?ver=18.0.5\"></script></body></html>"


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
        if path == "/javascript/lang/English/common.js" and MODE in ("vuln", "nojs_name"):
            return self._send(200, JS if MODE == "vuln" else "var x = 1;")
        if path == "/userportal/webpages/myaccount/login.jsp":
            if MODE in ("vuln", "nojs_name"):
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
