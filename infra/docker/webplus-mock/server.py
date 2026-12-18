#!/usr/bin/env python3
"""Talentsoft Web+ webplus.exe error-page path disclosure mock.

WEBPLUS_MODE:
  vuln     /webplus.exe?script=<x> answers with the Web+ error page quoting the script path
  patched  /webplus.exe answers with a generic 404
  echo     honeypot: every .exe path answers with the Web+ error page
WEBPLUS_DIR: folder holding webplus.exe, default "/cgi-bin".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBPLUS_MODE", "patched")
DIR = os.environ.get("WEBPLUS_DIR", "/cgi-bin")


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
        u = urlsplit(self.path)
        exe = u.path.rsplit("/", 1)[-1]
        folder = u.path[: len(u.path) - len(exe) - 1]
        if not exe.endswith(".exe") or folder != DIR:
            return self._send(404, "Not found")
        if MODE == "patched" or (MODE == "vuln" and exe != "webplus.exe"):
            return self._send(404, "Not found")
        script = parse_qs(u.query).get("script", [""])[0]
        self._send(200, "<html><body><h3>Web+ Error Message</h3>"
                        "<p>Unable to open script file 'C:\\Program Files\\Talentsoft\\Webplus\\scripts\\%s.wml' "
                        "and process the request.</p></body></html>" % script)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
