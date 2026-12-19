#!/usr/bin/env python3
"""Proxmox Virtual Environment web interface detected mock (no CVE).

GET /

PVEDET_MODE
  vuln     pve-api-daemon Server header and the login page markers
  body     page markers without the Server header (page-marker branch)
  hdr      Server header only, 200 page without markers (header branch)
  patched  the page is not served (404)
  echo     every path returns the marker page, no Server header (control must suppress it)
  partial  200 page with a single marker, no header (score of one: not reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PVEDET_MODE", "patched")
PAGE = (
    "<html><head><title>mock - Proxmox Virtual Environment</title>"
    '<link rel="stylesheet" type="text/css" href="/pve2/ext6/theme-crisp/resources/theme-crisp-all.css" />'
    '<link rel="stylesheet" type="text/css" href="/pve2/css/ext6-pve.css?ver=7.4-3" />'
    '<script type="text/javascript" src="/pve2/js/pvemanagerlib.js?ver=7.4-3"></script>'
    "<script>Proxmox.UserName = 'x'; PVE.UserName = ''; PVE.CSRFPreventionToken = '';</script>"
    "</head><body></body></html>"
)
PARTIAL = "<html><head><title>mock</title></head><body><script>PVE.UserName = '';</script></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "pve-api-daemon/3.0" if MODE in ("vuln", "hdr") else "mock"

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "hdr":
            return self._send(200 if path == "/" else 404, "<html></html>" if path == "/" else "Not found")
        if path == "/":
            if MODE in ("vuln", "body"):
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
