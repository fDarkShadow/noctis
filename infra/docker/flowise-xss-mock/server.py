#!/usr/bin/env python3
"""Flowise error page for an unknown id (CVE-2024-36423 / 37145 / 37146).

FLOWISE_XSS_MODE: vuln (1.4.3), patched (JSON error), sanitized (1.4.5 and later: tag stripped),
auth (credentials behind basic auth), other (same reply from another product).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("FLOWISE_XSS_MODE", "patched")
ROUTES = {"public-chatflows": "Chatflow", "chatflows-streaming": "Chatflow", "credentials": "Credential"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            title = "Another application" if MODE == "other" else "Flowise - Low-code LLM apps builder"
            self._send(200, f"<!DOCTYPE html><html><head><title>{title}</title></head><body></body></html>")
            return
        match = re.fullmatch(r"/api/v1/([a-z-]+)/([^/]+)", self.path)
        if not match or match[1] not in ROUTES:
            self._send(404, "Not found")
            return
        word, ident = ROUTES[match[1]], unquote(match[2])
        if MODE == "auth" and match[1] == "credentials":
            self._send(401, "")
        elif MODE == "patched":
            self._send(404, json.dumps({"message": f"{word} {ident} not found"}), "application/json")
        elif MODE == "sanitized":
            self._send(404, f"{word}  not found")
        else:
            self._send(404, f"{word} {ident} not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
