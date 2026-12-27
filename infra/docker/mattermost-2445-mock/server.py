#!/usr/bin/env python3
"""Mattermost public client configuration (CVE-2024-2445). Modes (MM_MODE): vuln (9.4.2), patched (9.4.3), old81 (8.1.9 under /mattermost), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MM_MODE", "patched")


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
        parts = urlsplit(self.path)
        prefix = "/mattermost" if MODE == "old81" else ""
        if parts.path != prefix + "/api/v4/config/client":
            return self._send(404, "Not found")
        version = {"vuln": "9.4.2", "old81": "8.1.9"}.get(MODE, "9.4.3")
        if MODE == "other":
            return self._send(200, '{"Version":"9.4.2","name":"another service"}', "application/json")
        self._send(200, '{"AboutLink":"x","BuildHashEnterprise":"none","BuildNumber":"7586560796","MinimumVersion":"1.0.0",'
                        '"Version":"%s"}' % version, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
