#!/usr/bin/env python3
"""Mock for the CVE-2026-9290 / 9185 / 9506 / 44716 tests.

LOT339_PRODUCT picks the product (wpum, 6storage, bagisto, pipecat), LOT339_MODE (vuln|patched) its release.
LOT339_VARIANT: "other" (another product), "catchall" (serves the looked-for file for any name),
"blocked" (6storage: admin-ajax refused by a filter, the readme still answers).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote

from mocklib import serve

PRODUCT = os.environ.get("LOT339_PRODUCT", "")
VULN = os.environ.get("LOT339_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT339_VARIANT", "")

COMPOSER = json.dumps({"name": "bagisto/bagisto", "type": "project"}, indent=4)
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _readme(self):
        if PRODUCT == "wpum":
            slug, title, tag = "wp-user-manager", "WP User Manager - User Profile Builder & Membership", "Stable Tag"
            version = "2.9.17" if VULN else "2.9.18"
        else:
            slug, title, tag = "6storage-rentals", "6Storage Rentals", "Stable tag"
            version = "2.22.0" if VARIANT == "blocked" else "2.31.0"
        if self.path != f"/wp-content/plugins/{slug}/readme.txt":
            return self._send(404, "Not found")
        if VARIANT == "other":
            title = "Some Other Plugin"
        self._send(200, f"=== {title} ===\n{tag}: {version}\n\n== Description ==\n", "text/plain")

    def do_GET(self):
        if PRODUCT in ("wpum", "6storage"):
            return self._readme()
        if PRODUCT == "bagisto":
            prefix = "/cache/original/../"
            if self.path.startswith(prefix):
                if VARIANT == "other":
                    if self.path == prefix + "composer.json":
                        return self._send(200, '{"name": "laravel/laravel"}', "application/json")
                elif VARIANT == "catchall" or (VULN and self.path == prefix + "composer.json"):
                    return self._send(200, COMPOSER, "application/json")
            return self._send(404, "Not found")
        if PRODUCT == "pipecat":
            if self.path == "/openapi.json":
                paths = {"/files/{filename}": {}, "/start": {"post": {"description": "Mimic Pipecat Cloud's /start endpoint."}}}
                if VARIANT == "other":
                    paths = {"/files/{filename}": {}}
                return self._send(200, json.dumps({"openapi": "3.1.0", "paths": paths}), "application/json")
            if self.path.startswith("/files/"):
                name = unquote(self.path[len("/files/"):])
                if VARIANT in ("catchall", "other"):
                    return self._send(200, PASSWD, "application/octet-stream")
                if name.startswith("../"):
                    if not VULN:
                        return self._send(403, '{"detail":"Access denied"}', "application/json")
                    if name.lstrip("./") == "etc/passwd":
                        return self._send(200, PASSWD, "application/octet-stream")
                return self._send(404, '{"detail":"Not Found"}', "application/json")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if PRODUCT != "6storage" or self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if VARIANT == "blocked":
            return self._send(403, "Forbidden")
        if form.get("action") == ["six_storage_get_user_info"] and VULN and VARIANT != "other":
            reply = json.dumps({"isSuccess": False, "returnMessage": "Something went wrong. Please contact support team.", "returnCode": ""}, separators=(",", ":"))
            return self._send(200, json.dumps(reply), "application/json")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
