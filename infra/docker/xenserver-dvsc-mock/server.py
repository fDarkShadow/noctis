#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# DVSC_MODE: vuln (main.js has no CSRF token), patched (main.js mentions X-CSRF-Token),
# nolist (login is a DVS Controller but /static/ is not listed), nologin (not a DVS Controller)
MODE = os.environ.get("DVSC_MODE", "patched")
BUILDS = ["1331123413", "1340000000"]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or []): self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p == "/login":
            if MODE == "nologin":
                return self._send(200, "<html><title>Router</title></html>")
            return self._send(200, "<html><title>XenServer DVS Controller</title></html>",
                              [("Set-Cookie", "DVSC_MGMT_UI_SESSION=abc; Path=/")])
        if p == "/static/" and MODE != "nolist":
            links = "".join('<li><a href="%s/">%s/</a></li>\n' % (b, b) for b in BUILDS)
            return self._send(200, "<html><h1>Directory listing for /static/</h1><ul>\n" + links + "</ul></html>")
        for b in BUILDS:
            if p == "/static/%s/nox/ext/apps/vmanui/main.js" % b:
                js = 'dojo.provide("nox.ext.apps.vmanui.main");\n'
                if MODE == "patched":
                    js += 'var h = {"X-CSRF-Token": oCsrfToken};\n'
                return self._send(200, js)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
