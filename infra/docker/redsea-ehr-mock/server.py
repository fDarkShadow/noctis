#!/usr/bin/env python3
"""Redsea Cloud eHR upload mock (CVE-2024-14037). The upload reply format is assumed. The "JSP engine" only multiplies.

REDSEA_MODE:
  vuln     stores the upload, returns its path and runs it once
  patched  uploads need a session
  static   stores the upload and serves its source
  other    accepts uploads but is not Redsea (the feed must not upload)
  catchall every page carries the Redsea favicon link (the feed must not upload)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("REDSEA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")

    files = {}

    def do_GET(self):
        if (self.path == "/RedseaPlatform/" and MODE != "other") or MODE == "catchall":
            self._send(200, '<html><link rel="icon" href="/RedseaPlatform/skins/images/favicon.ico"></html>')
        elif self.path.startswith("/RedseaPlatform/uploadfile/") and self.path[16:] in self.files:
            key = self.path[16:]
            if MODE == "static":
                self._send(200, self.files[key], "text/plain")
            else:
                a, b = re.search(r"\((\d+)L \* (\d+)L\)", self.files.pop(key)).groups()
                self._send(200, "NOCTIS%dZ" % (int(a) * int(b)))
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        m = re.search(r'name="fj_file"; filename="([\w.-]+)"\r\n[^\r]*\r\n\r\n(.*?)\r\n--', self._body(), re.S)
        if self.path != "/RedseaPlatform/PtFjk.mob?method=upload" or MODE == "patched" or not m:
            self._send(403, "Forbidden")
        else:
            key = "uploadfile/2024/05/10/20240510_1.jsp"
            self.files[key] = m.group(2)
            self._send(200, '{"success":true,"url":"%s"}' % key.replace("/", "\\/"), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
