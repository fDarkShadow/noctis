#!/usr/bin/env python3
"""GitLab web interface detection mock (no CVE).

GLD_MODE
  vuln      / /users/sign_in answers 200 with GitLab markers; /api/v4/version is public
  redirect  / /users/sign_in answers 302 to /users/password (two cookies); the target page carries the markers
  starting  / /users/sign_in answers 502 with the "GitLab is not responding" title
  patched   404 everywhere
  echo      every path answers 200 with a generic page (no GitLab markers)
  partial   / /users/sign_in answers 200 with a single marker (about.gitlab.com link)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GLD_MODE", "patched")
PAGE = (
    '<!DOCTYPE html><html><head><meta content="GitLab Community Edition" name="description">'
    '<meta content="GitLab" property="og:site_name"><title>Sign in \u00b7 GitLab</title></head>'
    '<body><script>gon.gitlab_url="http://gl.local";</script>'
    '<a href="https://about.gitlab.com/">About</a></body></html>'
)
STARTING = "<html>\n<head>\n  <title>GitLab is not responding (502)</title>\n</head>\n<body>Retry later</body></html>"
COOKIE = ("Set-Cookie", "_gitlab_session=abc123; path=/; HttpOnly")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        if not any(k == "Content-Type" for k, _ in headers):
            self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, "<html><head><title>Welcome</title></head><body>hello</body></html>")
        if MODE == "vuln":
            if path == "/users/sign_in":
                return self._send(200, PAGE, [COOKIE])
            if path == "/api/v4/version":
                return self._send(200, '{"version":"16.5.1","revision":"abcdef"}', [("Content-Type", "application/json")])
        if MODE == "redirect" and path == "/users/sign_in":
            return self._send(302, "<html>You are being redirected</html>", [("Location", "http://gl.local/users/password/new"), COOKIE, ("Set-Cookie", "other=1; path=/")])
        if MODE == "redirect" and path == "/users/password/new":
            return self._send(200, PAGE)
        if MODE == "starting" and path == "/users/sign_in":
            return self._send(502, STARTING)
        if MODE == "partial" and path == "/users/sign_in":
            return self._send(200, '<html><body><a href="https://about.gitlab.com/">x</a></body></html>')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
