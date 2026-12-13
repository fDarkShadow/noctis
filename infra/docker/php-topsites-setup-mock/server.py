#!/usr/bin/env python3
"""PHP TopSites setup mock. TS_MODE: vuln (admin/setup.php served) | patched (404) | echo (every path under the folder
serves the setup page -> the absent-file control suppresses it). TS_DIR: install folder (default /topsites)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TS_MODE", "patched")
DIR = os.environ.get("TS_DIR", "/topsites")
PAGE = "<html><head><title>PHP TopSites Setup</title><script>function mMOver(ob){ob.style.color='red'}</script></head></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "echo" and p.startswith(DIR + "/admin/"):
            return self._send(200, PAGE)
        if MODE == "vuln" and p == DIR + "/admin/setup.php":
            return self._send(200, PAGE)
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
