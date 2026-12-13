#!/usr/bin/env python3
"""Mock Request Tracker (RT) for CVE-2011-1686 / CVE-2011-1689 (version fingerprint).

RT_VERSION  — version announced (default 3.8.8 in vuln mode, 3.8.10 in patched mode)
RT_DIR      — serve the application under a sub-directory (e.g. /rt)
RT_REST     — "0": no REST root (404), only the login page footer carries the version
RT_LAYOUT   — "rt" (default): RT login page with the Best Practical credit
              "softrest": RT login page, but the REST root answers 200 with a generic page
              "decoy": generic page that mentions "RT 3.8.8" without the credit
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RT_MODE", "patched")
VERSION = os.environ.get("RT_VERSION", "3.8.8" if MODE == "vuln" else "3.8.10")
BASE = os.environ.get("RT_DIR", "").rstrip("/")
REST = os.environ.get("RT_REST", "1") != "0"
LAYOUT = os.environ.get("RT_LAYOUT", "rt")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if BASE and not (path == BASE or path.startswith(BASE + "/")):
            return self._send(404, "Not found")
        rel = path[len(BASE):] or "/"
        if rel == "/REST/1.0/" and LAYOUT == "softrest":
            return self._send(200, "<html><body>Welcome</body></html>")
        if rel == "/REST/1.0/" and REST and LAYOUT == "rt":
            return self._send(200, "RT/%s 200 Ok\n\n" % VERSION, "text/plain")
        if rel == "/":
            if LAYOUT == "decoy":
                return self._send(200, "<html><body>Status report RT 3.8.8 nightly</body></html>")
            return self._send(200, (
                "<html><head><title>Login</title></head><body>"
                "<form method=\"post\" action=\"%s/\"><input name=\"user\"></form>"
                "<p id=\"footer\"><span>RT %s Copyright 1996-2011 "
                "<a href=\"http://www.bestpractical.com?rt=%s\">Best Practical Solutions, LLC</a>."
                "</span></p></body></html>" % (BASE, VERSION, VERSION)))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
