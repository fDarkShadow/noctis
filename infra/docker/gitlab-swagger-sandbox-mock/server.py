#!/usr/bin/env python3
"""GitLab Swagger UI sandbox mock (CVE-2025-12029).

GITLAB_MODE: vuln (script reads relativeRootPath from the URL), patched (path comes from postMessage),
other (not GitLab: every URL answers a generic page quoting the parameter). PREFIX: install subpath."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GITLAB_MODE", "patched")
PREFIX = os.environ.get("PREFIX", "")
NAME = "sandboxed_swagger.0a1b2c3d.chunk.js"
PAGE = ('<!DOCTYPE html>\n<html>\n  <head>\n  <script src="%s/assets/webpack/%s" defer="defer"></script>\n  </head>\n'
        '  <body>\n    <div id="swagger-ui"></div>\n  </body>\n</html>\n' % (PREFIX, NAME))
JS = {
    "vuln": 't=Object(o.safeLoad)(t,{json:!0})),window.gon={relative_url_root:Object(s.s)("relativeRootPath")},'
            'Object(a.a)();',
    "patched": 'if("swagger-init"!==t.type||!t.spec)return;const{relativeRootPath:n}=t;window.gon={relative_url_root:n};',
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            self._send(200, "<html><body>relative_url_root relativeRootPath swagger-ui</body></html>")
        elif path == PREFIX + "/-/sandbox/swagger":
            self._send(200, PAGE)
        elif path == PREFIX + "/assets/webpack/" + NAME:
            self._send(200, JS[MODE], "application/javascript")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
