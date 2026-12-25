#!/usr/bin/env python3
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("SOUND4_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(n).decode("utf-8", "replace"))

    PAGE = ('<html><head><title>SOUND4</title></head><body><form method="post">'
            '<input name="username"><input type="password" name="password"></form></body></html>')

    def do_GET(self):
        if "restorefactory" in self.path:
            os._exit(1)  # a test must never call it
        if MODE == "index_only" and self.path == "/login.php":
            self._send(404, "Not found")
        elif MODE == "other":
            self._send(200, '<html><form><input name="username"><input name="password"></form></html>')
        elif MODE == "mention":
            self._send(200, "<html><body>We are a SOUND4 reseller.</body></html>")
        elif self.path in ("/login.php", "/index.php"):
            self._send(200, self.PAGE)
        else:
            # the factory reset script is deliberately not served
            self._send(404, "Not found")

    def do_POST(self):
        if "restorefactory" in self.path:
            os._exit(1)  # a test must never call it
        password = self._form().get("password", [""])[0]
        if MODE == "slow":
            time.sleep(3)
        sleep = re.match(r"\$\(sleep (\d+)\)$", password)
        if sleep and MODE in ("vuln", "index_only", "other", "mention"):
            time.sleep(min(int(sleep.group(1)), 20))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
