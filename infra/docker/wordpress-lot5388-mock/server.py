#!/usr/bin/env python3
"""WordPress mock for the Progress Planner, Featured Image from URL and Patreon WordPress feeds.

WP5388_APP      pp | fifu | patreon
WP5388_MODE     vuln | patched (set by the image)
WP5388_VERSION  release announced by readme.txt (default: the last affected / first fixed one)
WP5388_VARIANT  "" | closed (vulnerable build where the active proof is not reachable: license key
                set, or image locking off) | catchall (every POST answers "[]") |
                placeholder (Patreon: the picked image is locked, the handler sends its placeholder)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("WP5388_APP", "pp")
VULN = os.environ.get("WP5388_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WP5388_VARIANT", "")
PLUGINS = {
    "pp": ("progress-planner", "Progress Planner", "0.9.1", "0.9.2"),
    "fifu": ("featured-image-from-url", "Featured Image from URL (FIFU)", "4.8.1", "4.8.2"),
    "patreon": ("patreon-connect", "Patreon WordPress", "1.9.0", "1.9.1"),
}
SLUG, NAME, LAST, FIXED = PLUGINS[APP]
VERSION = os.environ.get("WP5388_VERSION") or (LAST if VULN else FIXED)
IMAGE = "/wp-content/uploads/2024/06/cover.png"
PNG = b"\x89PNG\r\n\x1a\n" + b"noctis" * 4


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct, headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj), "application/json; charset=UTF-8")

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if url.path == f"/wp-content/plugins/{SLUG}/readme.txt":
            return self._send(200, f"=== {NAME} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Release.\n", "text/plain")
        if APP == "pp" and route.startswith("/progress-planner/v1/get-stats/token/"):
            if VULN and VARIANT != "closed":
                return self._json(200, {"pending_updates": 2, "weekly_posts": 1, "activities": 3, "website_activity": {"score": 10}, "badges": {}, "website": "http://example.test", "todo": []})
            return self._json(400, {"code": "rest_invalid_param", "message": "Invalid parameter(s): token", "data": {"status": 400}})
        if APP == "patreon":
            if route.startswith("/wp/v2/media"):
                return self._send(200, json.dumps([{"source_url": f"http://example.test{IMAGE}"}]).replace("/", "\\/"), "application/json")
            if url.path == IMAGE:
                # The protection handler answers from PHP (no validators), Apache serves the file itself.
                locked = VARIANT != "closed"
                skipped = VULN and self.headers.get("Referer", "").lower().startswith("wp-admin")
                if locked and not skipped:
                    if VARIANT == "placeholder":
                        return self._send(200, PNG, "image/png", [("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT"), ("Cache-Control", "no-store, no-cache, must-revalidate"), ("Cache-Control", "post-check=0, pre-check=0")])
                    return self._send(200, PNG, "image/png", [("X-Powered-By", "PHP/8.1")])
                return self._send(200, PNG, "image/png", [("ETag", '"2a-61b"'), ("Accept-Ranges", "bytes")])
        if url.path == "/":
            return self._send(200, f'<html><body><img src="{IMAGE}"></body></html>', "text/html")
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        route = parse_qs(urlsplit(self.path).query).get("rest_route", [""])[0]
        if APP == "fifu":
            if VARIANT == "catchall" or (VULN and VARIANT != "closed" and route == "/featured-image-from-url/v2/save_sizes_api"):
                return self._send(200, '"[]"', "application/json; charset=UTF-8")
        return self._json(404, {"code": "rest_no_route", "data": {"status": 404}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
