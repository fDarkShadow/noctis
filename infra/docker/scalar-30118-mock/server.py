#!/usr/bin/env python3
"""Scalar proxy mock (CVE-2026-30118). vuln forwards Cookie upstream, patched drops it, other is an unrelated URL fetcher."""
import os
import urllib.request
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("SCALAR30118_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/ping":
            return self._send(200, "pong", "text/plain")
        if url.path != "/" or "scalar_url" not in url.query:
            return self._send(404, "Not found")
        target = parse_qs(url.query).get("scalar_url", [""])[0]
        if not target:
            if MODE == "other":
                return self._send(400, "Missing URL", "text/plain")
            return self._send(400, "The `scalar_url` query parameter is required.", "text/plain")
        headers = {}
        if MODE in ("vuln", "other") and self.headers.get("Cookie"):
            headers["Cookie"] = self.headers["Cookie"]
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(urllib.request.Request(target, headers=headers), timeout=5) as resp:
                return self._send(resp.status, resp.read(65536), "text/plain")
        except (OSError, ValueError):
            return self._send(502, "upstream error", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
