#!/usr/bin/env python3
"""Fedify mock — CVE-2025-54888 (version announced while fetching a signing key).

As the real library does, POST /inbox fetches signature.creator and then rejects the invalid signature.
FEDIFY_MODE: vuln (1.8.4), vuln_old (1.3.19), patched (1.8.5), generic (no Fedify token in the
User-Agent), nofetch (another server: rejects without fetching).
"""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FEDIFY_MODE", "patched")
AGENTS = {
    "vuln": "Fedify/1.8.4 (Node.js/22.24.0; +https://social.example)",
    "vuln_old": "Fedify/1.3.19 (Node.js/v22.24.0)",
    "patched": "Fedify/1.8.5 (Node.js/22.24.0; +https://social.example)",
    "generic": "node",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
        if self.path != "/inbox":
            self._send(404, b"Not found")
            return
        if MODE in AGENTS:
            try:
                url = json.loads(data)["signature"]["creator"].split("#")[0]
                if url.startswith(("http://", "https://")):
                    req = urllib.request.Request(url, headers={"User-Agent": AGENTS[MODE]})
                    urllib.request.urlopen(req, timeout=5).read()
            except Exception:
                pass
        self._send(401, b"Failed to verify the request signature.")

    def do_GET(self):
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
