#!/usr/bin/env python3
"""Dify CVE-2026-105762 mock: the console remote file upload.

DIFY_MODE=vuln fetches the URL before looking for an account (like 1.12.1), patched asks for a login (1.13.0).
"""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

VULN = os.environ.get("DIFY_MODE", "patched") == "vuln"
SQUID = os.environ.get("DIFY_SQUID", "") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, payload):
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/console/api/remote-files/upload":
            self._send(404, {"message": "Not found"})
            return
        if not VULN:
            self._send(401, {"code": "unauthorized", "message": "Invalid Authorization token."})
            return
        url = json.loads(body or b"{}").get("url", "")
        try:
            urllib.request.urlopen(url, timeout=3).read()
        except (OSError, ValueError):
            # DIFY_SQUID=1: the answer of a docker-compose install, where the fetch goes through squid
            message = (f"Access to '{url}' was blocked by SSRF protection" if SQUID
                       else f"Reached maximum retries (3) for URL {url}")
            self._send(500, {"error": {"message": message, "status": 500}})
            return
        self._send(500, {"code": "unknown", "message": "Internal Server Error"})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
