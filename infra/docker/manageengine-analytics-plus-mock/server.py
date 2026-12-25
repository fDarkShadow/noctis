#!/usr/bin/env python3
"""ManageEngine Analytics Plus mock (CVE-2025-8324): start page and a build-dated script.

AP_MODE: vuln (build of 2024), patched (build of August 2025), other (another application with old files).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        date = "Fri, 01 Aug 2025 09:00:00 GMT" if MODE == "patched" else "Mon, 18 Nov 2024 09:19:00 GMT"
        if self.path == "/index.html":
            target = "home" if MODE == "other" else "ZDBHome.cc"
            return self._send(200, '<meta http-equiv="refresh" content="0;url=%s">' % target)
        if self.path == "/v3_zr/compressed/zanalytics.js":
            body = b" * listed at http://reports.zoho.com/html/thirdparty.html\n"
            self.send_response_only(200)
            self.send_header("Last-Modified", date)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            return self.wfile.write(body)
        self._send(404, "Not found")

    def do_HEAD(self):
        self._send(404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
