#!/usr/bin/env python3
"""TimeLive mock — /timelive/Shared/FileDownload.aspx?FileName=<path> file download.

TLFD_MODE:
  vuln     FileName=..\\web.config returns the config, other names a not-found text
  patched  FileName is ignored (blank 200)
  always   every request returns the config (honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("TLFD_MODE", "patched")
CONFIG = ("<configuration><loggingConfiguration><categorySources><add name=\"All Events\"/></categorySources>"
          "<!-- Logging Application Block --></loggingConfiguration></configuration>")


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
        if u.path != "/timelive/Shared/FileDownload.aspx":
            return self._send(404, "Not found")
        if MODE == "always":
            return self._send(200, CONFIG)
        q = unquote(u.query)
        if MODE == "vuln" and q.startswith("FileName="):
            name = q[len("FileName="):]
            if name == "..\\web.config":
                return self._send(200, CONFIG)
            return self._send(200, "Could not find file " + name)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
