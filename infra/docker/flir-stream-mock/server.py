#!/usr/bin/env python3
"""FLIR thermal camera unauthenticated live stream mock.

FLIRS_MODE
  vuln      stream1.jpg is a JPEG, served by "Nexus Server"
  page      same, from lighttpd with a FLIR web page (page gate)
  patched   the stream needs authentication (401)
  catchall  every address returns a JPEG (the absent-stream control must suppress)
  otherweb  a JPEG at the stream address from a server that is not FLIR (product gate)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("FLIRS_MODE", "patched")
JPEG = bytes.fromhex("ffd8ffe000104a46494600010100000100010000") + b"\x00" * 200 + bytes.fromhex("ffd9")

class Handler(BaseHTTPRequestHandler):
    server_version = "Nexus Server/2.5.13.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return "lighttpd/1.4.28" if MODE in ("page", "otherweb") else self.server_version

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, JPEG, "image/jpeg")
        if path == "/":
            title = "FLIR Systems, Inc." if MODE != "otherweb" else "Webcam"
            return self._send(200, f"<html><head><title>{title}</title></head></html>")
        if path.startswith("/graphics/livevideo/stream/"):
            if MODE == "patched":
                return self._send(401, "Unauthorized")
            if path.endswith("/stream1.jpg"):
                return self._send(200, JPEG, "image/jpeg")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
