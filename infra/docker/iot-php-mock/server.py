#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve
from urllib.parse import parse_qs

# vuln: password concatenated into SQL; patched: prepared statement; rewrite_off: same as vuln but
# only /index.php/userlogin exists; accept_all: any login is accepted (no injection); other: 404.
MODE = os.environ.get("IOT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_POST(self):
        form = parse_qs(self._body().decode("utf-8", "replace"))
        route = "/index.php/userlogin" if MODE == "rewrite_off" else "/userlogin"
        if MODE == "other" or self.path != route:
            return self._send(404, "Not found")
        user = form.get("username", [""])[0]
        pwd = form.get("pwd", [""])[0]
        ok = MODE == "accept_all" or (MODE in ("vuln", "rewrite_off") and pwd == "' OR 'a'='a")
        self._send(200, '{"username":"%s"}' % user if ok else "", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
