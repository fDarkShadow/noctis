#!/usr/bin/env python3
import json
import os
import re
import time
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

# MODE: vuln (plugin API anonymous) | patched (redirect to the login page) | open (every
# route answers success) | other (another application with a /plugin/list route)
MODE = os.environ.get("METERSPHERE_MODE", "patched")

class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode("latin-1")


class Handler(Base):
    def do_GET(self):
        path = urlsplit(self.path).path
        ok = lambda data: self._send(200, json.dumps({"success": True, "message": None, "data": data}),
                                     "application/json")
        if path == "/display/info":
            if MODE == "other":
                return ok([])
            return ok([{"paramKey": "ui.logo"}, {"paramKey": "ui.loginLogo"}])
        if path == "/plugin/list" and MODE in ("vuln", "other", "open"):
            return ok(None)
        if MODE == "open":
            return ok(None)
        self._send(302, "", headers=[("Location", "/login"), ("Authentication-Status", "invalid")])


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
