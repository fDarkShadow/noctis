#!/usr/bin/env python3
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LOBE_MODE", "patched")


def fetch(url, data=None):
    try:
        with urllib.request.urlopen(url, data=data, timeout=5) as r:
            return r.read()
    except Exception:
        return b""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # vuln: /api/proxy without login (private hosts refused); old: no host filter; patched: route moved to /webapi/proxy;
    # other: another application with an /api/proxy of its own
    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<title>Dashboard</title>")
        if self.path == "/chat":
            return self._send(200, "<title>LobeChat</title>")
        self._send(404, "Not found")

    def do_POST(self):
        url = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        refused = '{"error":"Not support internal host proxy"}'
        if MODE == "other":
            return self._send(400, '{"error":"bad request"}', "application/json")
        route = "/api/proxy" if MODE in ("vuln", "old") else "/webapi/proxy"
        if self.path != route:
            return self._send(404, "<title>LobeChat</title>404")
        if MODE == "old":
            body = fetch(url)
            return self._send(200 if body else 500, body, "text/plain")
        host = urlsplit(url).hostname or ""
        # The real filter refuses private hosts; the mock refuses loopback only, so the lab OOB server is reached
        if host in ("", "localhost") or host.startswith("127."):
            return self._send(400, refused, "application/json")
        self._send(200, fetch(url), "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
