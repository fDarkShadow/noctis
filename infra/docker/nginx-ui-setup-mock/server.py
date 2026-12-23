#!/usr/bin/env python3
"""Nginx UI first-run API as answered by 2.3.7 (vuln) and 2.3.8 (patched). Modes also: installed, expired, other (catch-all)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NGINXUI_SETUP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, body):
        self._send(code, body, "application/json; charset=utf-8")

    def do_GET(self):
        if MODE == "other":
            return self._json(200, '{"lock":false,"message":"ok"}')
        if self.path == "/api/install":
            lock = "true" if MODE == "installed" else "false"
            timeout = "true" if MODE == "expired" else "false"
            return self._json(200, '{"lock":%s,"timeout":%s}' % (lock, timeout))
        return self._json(404, '{"message":"not found"}')

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other":
            return self._json(200, '{"message":"ok"}')
        if MODE == "patched":
            if self.path == "/api/restore":
                return self._json(403, '{"message":"Authorization failed"}')
            return self._json(404, '{"message":"not found"}')
        if self.path == "/api/install":
            return self._json(400, '{"scope":"middleware","code":40000,"message":"invalid request format"}')
        if self.path == "/api/restore":
            if MODE in ("installed", "expired"):
                return self._json(403, '{"message":"Authorization failed"}')
            return self._json(500, '{"scope":"backup","code":4511,"message":"Backup file not found: {0}"}')
        return self._json(404, '{"message":"not found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
