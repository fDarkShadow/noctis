#!/usr/bin/env python3
# Winter CMS with the Dusk plugin. WINTER_MODE: vuln (route answers), patched (404),
# laravel (plain Laravel Dusk, no Winter), catchall (answers [] on every path).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WINTER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        cookie = "laravel_session" if MODE == "laravel" else "winter_session"
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", cookie + "=abc; path=/; httponly")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "catchall" or (MODE in ("vuln", "laravel") and path == "/_dusk/user/backend"):
            self._send(200, "[]", "application/json")
        else:
            self._send(404, "<title>Page not found (404)</title>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
