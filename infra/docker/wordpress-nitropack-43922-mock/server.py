#!/usr/bin/env python3
"""NitroPack AJAX shortcodes mock (CVE-2024-43922).

NITRO_MODE: vuln      1.16.7 with NITROPACK_AJAX_SHORTCODES: processes data[] shortcodes anonymously
            disabled  1.16.7 without the constant: admin-ajax answers "0"
            patched   1.16.8 with the constant: ignores data[] and answers "Invalid shortcode input"
            echo      catch-all that repeats the decoded request in a success reply (must not be reported)
NITRO_HIDE_README=1 answers 404 on the readme; NITRO_README_VERSION overrides the announced release; NITRO_PREFIX serves the site under a directory.
"""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("NITRO_MODE", "patched")
PREFIX = os.environ.get("NITRO_PREFIX", "")
VERSION = os.environ.get("NITRO_README_VERSION") or ("1.16.8" if MODE == "patched" else "1.16.7")
README = ("=== NitroPack – Caching & Speed Optimization for Core Web Vitals ===\n"
          "Contributors: nitropack\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release.\n") % (VERSION, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == PREFIX + "/wp-content/plugins/nitropack/readme.txt" and os.environ.get("NITRO_HIDE_README") != "1":
            self._send(200, README, "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        form = parse_qs(raw)
        if MODE == "echo":
            seen = [base64.b64decode(i).decode("utf-8", "replace") for i in form.get("data[]", [])]
            return self._send(200, json.dumps({"success": True, "data": {"request": raw, "decoded": seen}}))
        if form.get("action") != ["nitro_shortcode_ajax"] or MODE == "disabled":
            return self._send(400, "0", "text/html")
        items = form.get("data[]")
        if MODE != "vuln" or not items:
            return self._send(400, '{"success":false,"data":{"message":"Invalid shortcode input"}}')
        out = {}
        for item in items:
            sc = json.loads(base64.b64decode(item))
            out[item] = "[%s ]" % sc["tag"]
        self._send(200, json.dumps({"success": True, "data": out}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
