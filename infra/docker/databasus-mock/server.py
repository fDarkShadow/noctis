#!/usr/bin/env python3
"""Databasus mock (CVE-2026-110770).

DATABASUS_MODE: vuln (3.61.0, old reset handler), patched (3.65.0, route gone),
proxied (version 3.61.0 but the reset endpoint is blocked by a proxy -> version finding),
late (3.64.0, past the CVE record range, old handler), dev (self-built, version "dev", old handler -> probe finding), other (not Databasus, same API paths).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DATABASUS_MODE", "patched")
VERSION = {"vuln": "3.61.0", "patched": "3.65.0", "proxied": "3.61.0", "dev": "dev", "other": "3.61.0", "late": "3.64.0"}[MODE]
TITLE = "Backup Console" if MODE == "other" else "Databasus - databases backups (PostgreSQL, MySQL, MongoDB)"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, f"<!doctype html><html><head><title>{TITLE}</title></head></html>", "text/html")
        elif self.path == "/api/v1/system/version":
            self._send(200, json.dumps({"version": VERSION}))
        else:
            self._send(404, '{"code":"not_found"}')

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/api/v1/users/reset-password":
            self._send(404, '{"code":"not_found"}')
        elif MODE == "patched":
            self._send(404, '{"code":"not_found","detail":"no API operation matches the path"}')
        elif MODE == "proxied":
            self._send(403, "Forbidden", "text/plain")
        else:
            self._send(400, '{"error":"user with this email does not exist"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
