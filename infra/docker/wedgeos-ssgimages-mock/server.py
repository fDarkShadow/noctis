#!/usr/bin/env python3
"""Wedge Networks WedgeOS mock — /ssgmanager/ssgimages name parameter path traversal.

WEDGE_MODE:
  vuln     name is joined to the images folder without filtering: "../" steps reach /etc/shadow
  patched  name is restricted to an image file name: any traversal answers 404
  echo     honeypot returning a shadow entry for any ssgimages request whose name ends in etc/shadow
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WEDGE_MODE", "patched")
BASE = "/opt/wedge/ssgmanager/images"
SHADOW = "root:!:16000:0:99999:7:::\ndaemon:*:16000:0:99999:7:::\n"
FILES = {"/etc/shadow": SHADOW}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/ssgmanager/ssgimages":
            self._send(404, "Not Found")
            return
        name = parse_qs(u.query, keep_blank_values=True).get("name", [""])[0]
        if MODE == "echo":
            self._send(200, SHADOW if name.endswith("etc/shadow") else "")
            return
        if MODE == "vuln":
            key = posixpath.normpath(BASE + "/" + name)
            if key in FILES:
                self._send(200, FILES[key])
                return
        self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
