#!/usr/bin/env python3
"""Spring Boot blog mock: an /admin interceptor that compares the path as text.

SPRINGBOOTBLOG_MODE: vuln      /;/admin/links and /admin/css/../links reach the controller
  patched   the path is normalised first: both are redirected to the login
  path_parameter / dot_segment  only that one of the two spellings gets through
  other     same flaw behind a different product's login page
  catchall  every admin path, the plain one too, answers the template error
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SPRINGBOOTBLOG_MODE", "patched")
LOGIN = """<!DOCTYPE html><html><head><title>Blog - login</title></head><body>
<h3 class="text-center m-t-10"> Login My Blog</h3>
<form id="loginForm" method="post"><input type="hidden" name="_csrf_token" value="abc"/><input name="username"/><input name="password"/>
<input name="remember_me" type="checkbox"/></form></body></html>"""
ERROR = ('{"status":500,"error":"Internal Server Error","message":"An error happened during template parsing '
         '(template: \\"class path resource [templates/admin/links.html]\\")"}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _login(self):
        self._send(302, "", headers=[("Location", "/admin/login")])

    def do_GET(self):
        path = self.path
        if path == "/admin/login":
            page = LOGIN.replace("Login My Blog", "Login My Shop") if MODE == "other" else LOGIN
            self._send(200, page)
        elif path == "/admin/links":
            if MODE == "catchall":
                self._send(500, ERROR, "application/json")
            else:
                self._login()
        elif path in ("/;/admin/links", "/admin/css/../links"):
            spelling = "path_parameter" if path.startswith("/;/") else "dot_segment"
            if MODE == "patched" or MODE in ("path_parameter", "dot_segment") and MODE != spelling:
                self._login()
            else:
                self._send(500, ERROR, "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
