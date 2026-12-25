#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected release; patched: fixed release; child: only a child theme answers in the folder;
# other: another product; echo: every URL answers 200 and repeats the request.
MODE = os.environ.get("UNCODE_MODE", "patched")
VERSION = os.environ.get("UNCODE_VERSION", "2.9.1.7" if MODE == "patched" else "2.9.1.6")
NAME = "Uncode Child" if MODE == "child" else "Uncode"
STYLE = "/*\r\nTheme Name: %s\r\nTheme URI: http://www.undsgn.com\r\nVersion: %s\r\n*/\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, form):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, "%s %s" % (self.path, form))
        prefix = os.environ.get("UNCODE_PREFIX", "")
        if MODE != "other" and path == prefix + "/wp-content/themes/uncode/style.css":
            return self._send(200, STYLE % (NAME, VERSION), "text/css")
        self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
