#!/usr/bin/env python3
"""phpMyFAQ password reset mock (CVE-2026-35675): vuln checks the pair and answers 409, patched always 200."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("PMF_35675_MODE", "patched") == "vuln"
PREFIX = os.environ.get("PMF_35675_PREFIX", "")
OTHER = os.environ.get("PMF_35675_OTHER", "") == "1"
HOME = ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>phpMyFAQ - FAQ</title>'
        '<meta content="phpMyFAQ %s" name="application-name"></head><body></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get("User-Agent") is None:
            # Real phpMyFAQ 3.1+ fails with a TypeError on such a request.
            return self._send(500, "Internal Server Error")
        if self.path == PREFIX + "/index.php":
            if OTHER:
                self._send(200, "<html><head><title>Other app</title></head></html>", "text/html")
            else:
                self._send(200, HOME % ("4.1.2" if VULN_MODE else "4.1.3"), "text/html")
        else:
            self._send(404, "Not found", "text/plain")

    def do_PUT(self):
        if self.headers.get("User-Agent") is None:
            # Real phpMyFAQ 3.1+ fails with a TypeError on such a request.
            return self._send(500, "Internal Server Error")
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != PREFIX + "/api/user/password/update":
            return self._send(404, "Not found", "text/plain")
        try:
            json.loads(data)
        except ValueError:
            return self._send(400, '{"error":"Invalid request"}')
        if VULN_MODE or OTHER:
            self._send(409, json.dumps({"error": "User name or e-mail address not found."}))
        else:
            self._send(200, json.dumps({"success": "Email has been sent."}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
