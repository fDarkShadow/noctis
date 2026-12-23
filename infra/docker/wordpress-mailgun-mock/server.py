#!/usr/bin/env python3
"""Mailgun for WordPress mock for CVE-2026-78003.

MAILGUN_MODE: vuln (2.2.0), patched (2.2.1), hidden (2.2.0, admin-ajax.php blocked), other (no
plugin, every page echoes the request), inactive (2.2.0 files present, plugin deactivated).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MAILGUN_MODE", "patched")
VERSION = "2.2.1" if MODE == "patched" else "2.2.0"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html>%s Mailgun Stable tag: 1.0.0</html>" % self.path)
        if urlsplit(self.path).path == "/wp-content/plugins/mailgun/readme.txt":
            return self._send(200, "Mailgun for WordPress\r\n=====================\r\n\r\nContributors: mailgun\r\nStable tag: %s\r\n" % VERSION,
                              "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other" or self.path != "/wp-admin/admin-ajax.php?action=add_list":
            return self.do_GET()
        if MODE == "hidden":
            return self._send(403, "Forbidden")
        if MODE == "inactive":
            return self._send(400, "0")
        if MODE == "patched":
            return self._send(403, '{"status":403,"message":"Invalid request."}')
        self._send(200, '{"status":500,"message":"s."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
