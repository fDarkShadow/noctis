#!/usr/bin/env python3
"""GitLab sign-in page carrying gon.revision. GL_REVISION is chosen by the inventory, GL_SAML adds the SAML button."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GL_MODE", "patched")
REVISION = os.environ.get("GL_REVISION") or ("c6278efbbd1" if MODE == "vuln" else "6489124984c")
SAML = os.environ.get("GL_SAML", "1") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if urlsplit(self.path).path != "/users/sign_in":
            code, body = 404, "Not Found"
        else:
            gon = 'gon.api_version="v4";gon.gitlab_url="http://gitlab.example";' if MODE != "other" else ""
            button = '<a href="/users/auth/saml">SAML</a>' if SAML else ""
            code, body = 200, ('<!DOCTYPE html><html><head><script>window.gon={};%sgon.revision="%s";</script></head>'
                               '<body><h1>Sign in</h1>%s</body></html>') % (gon, REVISION, button)
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
