#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# APROX_MODE: vuln (V6 build 03.12.2009), patched (newer build), echo (every path answers the build text)
MODE = os.environ.get("APROX_MODE", "patched")
DIR = os.environ.get("APROX_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        text = "<?php // AproxEngine Version V6 build 03.12.2009 ?>"
        if MODE == "echo":
            return self._send(200, text)
        if self.path == DIR + "/engine/inc/sql_login.inc":
            if MODE == "vuln":
                return self._send(200, text)
            return self._send(200, "<?php // AproxEngine Version V7 build 01.06.2011 ?>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
