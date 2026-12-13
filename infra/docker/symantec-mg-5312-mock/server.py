#!/usr/bin/env python3
"""Symantec Messaging Gateway ChartStream traversal mock (CVE-2016-5312).

SMG5312_MODE:
  vuln     ChartStream?sn=../../WEB-INF/lib returns the library listing; unknown names fail
  patched  sn is confined to the chart directory: every traversal answers 404
  echo     honeypot: every request returns the library listing
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SMG5312_MODE", "patched")
PATH = "/brightmail/servlet/com.ve.kavachart.servlet.ChartStream"
LISTING = "commons-io.jar\nrngpack.jar\napache-mime4j.jar\napache-mime-1.jar\nsun-mail.jar\nvontu-detection.jar\n"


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
        parts = urlsplit(self.path)
        sn = parse_qs(parts.query).get("sn", [""])[0]
        if MODE == "echo":
            self._send(200, LISTING)
        elif parts.path == PATH and MODE == "vuln" and sn == "../../WEB-INF/lib":
            self._send(200, LISTING)
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
