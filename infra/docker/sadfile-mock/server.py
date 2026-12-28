#!/usr/bin/env python3
"""SadFile function/api.php?getPolicy (CVE-2026-160551).

vuln: redirects to login.html and still answers. warned: the same with
display_errors on (200, notice before the JSON). patched: exits after the
redirect. public: an unrelated API answering the same JSON to everyone."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("SADFILE_MODE", "patched")
JSON = '{"status":200,"message":"success","data":[{"id":"1","name":"local"}]}'
NOTICE = ("<br />\n<b>Warning</b>:  Undefined array key \"user\" in "
          "<b>/var/www/html/function/function.php</b> on line <b>14</b><br />\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/function/api.php?getPolicy=1":
            return self._send(404, "Not found")
        login = [("Location", "http://%s/login.html" % self.headers.get("Host", ""))]
        if MODE == "vuln":
            return self._send(302, JSON, headers=login)
        if MODE == "warned":
            return self._send(200, NOTICE + JSON)
        if MODE == "public":
            return self._send(200, JSON, "application/json")
        self._send(302, "", headers=login)

if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
