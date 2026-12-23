#!/usr/bin/env python3
import os
import json
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("SPARKVIEW_MODE", "patched") == "vuln"
VARIANT = os.environ.get("SPARKVIEW_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        if self.path != "/surface_min.js":
            self._send(404, "Not found")
            return
        build = "1105" if VULN else "1127"
        name = "otherGlobal" if VARIANT == "other" else "svGlobal"
        js = 'var %s=%s||{logger:null,util:{}};%s.version="7.2.0";%s.build="%s";' % (name, name, name, name, build)
        self._send(200, js, "application/javascript")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
