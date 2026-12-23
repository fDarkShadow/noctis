#!/usr/bin/env python3
"""Roxy-WI login page, /api/gpt and /internal/show_version.

ROXY_MODE:    vuln | patched
ROXY_VERSION: overrides the version of /internal/show_version
ROXY_VARIANT: "" | other (another product that also answers 415 on /api/gpt)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("ROXY_MODE", "patched") == "vuln"
VARIANT = os.environ.get("ROXY_VARIANT", "")
VERSION = os.environ.get("ROXY_VERSION") or ("8.2.8.2" if VULN else "8.3.0")

LOGIN = ('<html lang="en"><body><div id="main_div"><div id="login-form"><span id="logo_span">'
         '<img src="/static/images/logo_login.png"></span><form class="form-horizontal" id="auth" method="post">'
         '</form></div></div></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?", 1)[0] == "/login":
            self._send(200, "<html><title>Sign in</title></html>" if VARIANT == "other" else LOGIN)
        elif self.path == "/internal/show_version" and VARIANT != "other":
            self._send(200, '{"current_ver":"%s","need_update":0,"new_ver":""}' % VERSION, "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/api/gpt":
            self._send(404, "Not found")
        elif not VULN and VARIANT != "other":
            self._send(401, '{"error":"Authorize first"}', "application/json")
        elif self.headers.get("Content-Type") != "application/json":
            self._send(415, '{"error":"Unsupported Media Type"}', "application/json")
        else:
            self._send(500, '{"error":"upstream"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
