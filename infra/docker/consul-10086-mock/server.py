#!/usr/bin/env python3
"""Consul stand-in for CVE-2024-10086.

MOCK_MODE: vuln (1.19.2, text/html error) | patched (1.20.0, text/plain) | old (1.14.0, prefixed rpc error)
           | ent-fixed (1.18.5+ent, peering disabled) | echo (returns the request body as HTML)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
VERSIONS = {"vuln": "1.19.2", "patched": "1.20.0", "old": "1.14.0", "ent-fixed": "1.18.5+ent"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo" or self.path != "/ui/":
            return self._send(404, "Not found")
        self._send(200, "<!DOCTYPE html>\n<html><head>\n<title>Consul by HashiCorp</title>\n"
                        f"  <!-- CONSUL_VERSION: {VERSIONS[MODE]}\n -->\n</head></html>\n",
                   "text/html; charset=utf-8")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if MODE == "echo":
            return self._send(500, raw, "text/html; charset=utf-8")
        if self.path != "/v1/peering/establish":
            return self._send(404, "Not found")
        if MODE == "ent-fixed":
            return self._send(500, "rpc error: code = FailedPrecondition desc = peering must be enabled to use this endpoint")
        try:
            name = str(json.loads(raw).get("PeerName", ""))
        except (ValueError, AttributeError):
            return self._send(400, "Request decode failed")
        message = f"{name} is not a valid peer name: a valid peering name must consist of lower case alphanumeric characters or '-'"
        if MODE == "old":
            return self._send(500, "rpc error: code = Unknown desc = " + message)
        self._send(500, message, "text/html; charset=utf-8" if MODE == "vuln" else "text/plain; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
