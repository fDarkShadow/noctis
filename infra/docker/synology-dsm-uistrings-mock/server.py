#!/usr/bin/env python3
"""Synology DSM mock — /scripts/uistrings.cgi lang parameter path traversal.

SYNODSM_MODE:
  vuln     lang is joined to the strings folder without filtering: the "../" steps reach /etc/synoinfo.conf
           (the run of slashes after the leading dot is collapsed, as the original does).
  patched  lang is restricted to a language code: any traversal answers an empty 200 page.
  echo     honeypot returning the configuration for any uistrings.cgi request whose lang ends in synoinfo.conf.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SYNODSM_MODE", "patched")
BASE = "/usr/syno/synoman/webman/texts"
CONF = "secure_admin_port=5001\nhttps_port=5001\nsupportraid=yes\nupnpmodel=DS213\n"
FILES = {"/etc/synoinfo.conf": CONF, "/usr/syno/synoman/webman/texts/enu/strings": "welcome=Welcome\n"}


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
        if u.path != "/scripts/uistrings.cgi":
            self._send(404, "Not Found")
            return
        lang = parse_qs(u.query, keep_blank_values=True).get("lang", [""])[0]
        if MODE == "echo":
            self._send(200, CONF if lang.endswith("synoinfo.conf") else "")
            return
        if MODE == "vuln":
            key = posixpath.normpath(BASE + "/" + lang.lstrip("."))
            self._send(200, FILES.get(key, ""))
        else:
            self._send(200, "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
