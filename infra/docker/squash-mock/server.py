#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("SQUASH_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/login":
            return self._send(200, "<html><head><title>Squash | Log In</title></head>"
                              "<body><h1>Log in to Squash</h1></body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other":
            return self._send(422)
        if self.path != "/api/1.0/symbolication":
            return self._send(404, "Not found")
        # "patched": the endpoint sits behind authentication (no fixed release exists).
        self._send(422 if MODE == "vuln" else 401)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
