#!/usr/bin/env python3
"""GitLab mock for CVE-2024-8116: the sign-in page with gon.revision of a release. GITLAB_VARIANT = <7 hex> | patched-<x> | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VARIANT = os.environ.get("GITLAB_VARIANT", "patched-17.6.2")
# first 11 hex digits of the release commits
REVISIONS = {"5f698b1": "5f698b1a1b2", "969e1ff": "969e1ff1a2b", "patched-17.6.2": "6ff444aad3a",
             "patched-17.4.6": "2ab828bdc18", "patched-16.8": "16896fceb7a"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code, page = 404, "Not found"
        if self.path.split("?")[0] == "/users/sign_in":
            code = 200
            if VARIANT == "other":
                page = "<html><head><title>Sign in</title></head><body>Some other application</body></html>"
            else:
                page = ('<html><head><title>Sign in · GitLab</title><script>window.gon={};gon.api_version="v4";'
                        'gon.gitlab_url="http://gitlab.example";gon.revision="%s";</script></head><body></body></html>'
                        % REVISIONS[VARIANT])
        body = page.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
