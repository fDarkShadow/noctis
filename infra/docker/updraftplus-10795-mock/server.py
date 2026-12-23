#!/usr/bin/env python3
"""UpdraftPlus remote-control listener (CVE-2026-10795). Modes: vuln, patched, unconnected (affected, no key)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("UPDRAFT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/updraftplus/readme.txt":
            version = "1.26.5" if MODE == "patched" else "1.26.4"
            return self._send(200, "=== UpdraftPlus: WP Backup & Migration Plugin ===\nStable tag: %s\n" % version, "text/plain")
        return self._send(200 if self.path == "/" else 404, "<html><title>blog</title></html>")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        key = form.get("key_name", [""])[0]
        msg = form.get("udrpc_message", [""])[0]
        forged = form.get("format") == ["1"] and re.match(r"004AAAA[0-9a-f]{16}[A-Za-z0-9+/]+=*$", msg)
        if self.path == "/" and forged and MODE == "vuln" and key == "0.central.updraftplus.com":
            return self._send(200, '{"format":2,"key_name":"%s","udrpc_message":"15BmockreplyKf8=","signature":"c2ln"}' % key)
        if self.path == "/" and forged and MODE != "unconnected":
            return self._send(200, "")
        return self._send(200, "<html><title>blog</title></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
