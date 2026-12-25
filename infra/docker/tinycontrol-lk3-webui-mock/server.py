#!/usr/bin/env python3
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("LK3_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            self._send(200, "<response><status>ok</status></response>", "text/xml")
        elif self.path == "/xml/stat.xml":
            sw = "1.58a" if MODE == "vuln" else "1.67"
            self._send(200, '<?xml version="1.0" encoding="UTF-8"?>\n<response>\n<out>000000</out>\n<hw>3.0</hw>\n'
                       f"<sw>{sw}</sw>\n<sname>LK3</sname>\n<oname0>OUT0</oname0>\n<iname0>INPD1</iname0>\n</response>\n", "text/xml")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
