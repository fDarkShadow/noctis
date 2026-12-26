#!/usr/bin/env python3
"""Mock of the GL.iNet /rpc setup status and /cgi-bin/glc, from the vendor advisory."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("GLINET_MODE", "patched")  # vuln, patched, blocked, catchall, legacy, other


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

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        if MODE == "legacy" and self.path == "/cgi-bin/api/router/hello":
            self._send(200, json.dumps({"model": "b2200", "version": os.environ.get("GLINET_VERSION", "3.216")}), "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        if MODE in ("other", "legacy"):
            self._send(404, "Not found")
            return
        if self.path == "/rpc" and '"check_initialized"' in body:
            version = os.environ.get("GLINET_VERSION") or ("4.5.16" if MODE != "patched" else "4.6.2")
            self._send(200, json.dumps({"id": 1, "jsonrpc": "2.0", "result": {"model": "mt3000", "firmware_version": version, "initialized": True}}), "application/json")
            return
        if self.path != "/cgi-bin/glc":
            self._send(404, "Not found")
            return
        if MODE == "catchall":
            self._send(200, ' 0 {"proto":"dhcp"}', "text/plain")
            return
        if MODE in ("patched", "blocked"):
            self._send(403, "Forbidden")
            return
        obj = json.loads(body).get("object", "")
        if obj in ("cable", "../rpc/cable"):
            self._send(200, ' 0 {"proto":"dhcp"}', "text/plain")
        else:
            self._send(200, " -1 No such file or directory", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
