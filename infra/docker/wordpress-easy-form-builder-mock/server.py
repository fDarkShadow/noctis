#!/usr/bin/env python3
"""Easy Form Builder mock for CVE-2026-13439.

vuln    : 4.0.11 readme, short recovery token looked up (200 success:false)
patched : 4.0.12 readme, short token rejected with 400
norest  : 4.0.11 readme, REST API closed (version-only finding)
other   : WordPress without the plugin, every unknown path answers the home page
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("EFB_MODE", "patched")
VERSION = "4.0.12" if MODE == "patched" else "4.0.11"
README = (f"=== Easy Form Builder by WhiteStudio — Drag & Drop Form Builder ===\n"
          f"Stable tag: {VERSION}\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body)
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = unquote(self.path)
        if MODE == "other":
            return self._send(200, "<html><title>Just another WordPress site</title></html>", "text/html")
        if path == "/wp-content/plugins/easy-form-builder/readme.txt":
            return self._send(200, README, "text/plain")
        if path == "/?rest_route=/Emsfb/v1/nonce/refresh" and MODE != "norest":
            return self._send(200, {"nonce": "0123456789"})
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = unquote(self.path)
        if path == "/?rest_route=/Emsfb/v1/forms/recovery/efb_set_password" and MODE in ("vuln", "patched"):
            refused = {"success": False, "data": "Error! Please try again later."}
            return self._send(200 if MODE == "vuln" else 400, refused)
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
