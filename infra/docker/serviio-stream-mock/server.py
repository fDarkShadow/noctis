#!/usr/bin/env python3
"""Serviio console mock for the version test of CVE-2025-34101.

SERVIIO_MODE
  vuln     1.8 on Windows.
  patched  1.9 on Windows.
  linux    1.8 on Linux: the flaw is in the Windows release only.
  freebsd  1.8 on FreeBSD: not Windows either.
  other    an application document from another product (its own Server header).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SERVIIO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        if MODE == "other":
            return "nginx"
        os_name = {"linux": "Linux", "freebsd": "FreeBSD"}.get(MODE, "Windows 7")
        return os_name + ", UPnP/1.0 DLNADOC/1.50, Serviio/" + ("1.9" if MODE == "patched" else "1.8")

    def _send(self, code, body, ct):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/rest/application":
            self._send(404, "Not found", "text/plain")
            return
        version = "1.9" if MODE == "patched" else "1.8"
        edition = "<edition>PRO</edition>"
        self._send(200, '<?xml version="1.0" encoding="UTF-8" ?>\n<application><version>' + version + "</version>"
                   + edition + "</application>", "application/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
