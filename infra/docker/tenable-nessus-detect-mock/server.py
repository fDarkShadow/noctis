#!/usr/bin/env python3
"""Tenable Nessus web interface detection mock (no CVE).

GET /feed

NESSUS_DET_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("NESSUS_DET_MODE", "patched")
PAGE = "<?xml version=\"1.0\" ?><reply><seq>1</seq><status>OK</status><contents><feed>ProfessionalFeed (Direct)</feed><server_version>10.7.2</server_version><web_server_version>10.7.2</web_server_version><nessus_type>Nessus (Home)</nessus_type></contents></reply>"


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/feed":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
