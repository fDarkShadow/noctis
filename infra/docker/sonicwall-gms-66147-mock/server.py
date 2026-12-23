#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

# SonicWall GMS console titles (CVE-2026-66147). Modes: vuln (9.3), patched (9.6), minor (9.5), login
# (title only on /sgms/login), other (unrelated page mentioning GMS in the body only).
MODE = os.environ.get("GMS_MODE", "patched")
VER = {"vuln": "9.3", "patched": "9.6", "minor": "9.5", "login": "9.4"}.get(MODE)


def page(title):
    return "<html><head><title>%s</title></head><body><form></form></body></html>" % title


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            return self._send(200, "<html><head><title>Docs</title></head><body>SonicWall Universal Management Suite v9.3 manual</body></html>")
        if MODE == "login":
            if path == "/sgms/login":
                return self._send(200, page("Global Management System %s Login" % VER))
            return self._send(404, "not found")
        if path == "/":
            return self._send(200, page("SonicWall Universal Management Suite v%s" % VER))
        self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
