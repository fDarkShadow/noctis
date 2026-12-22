#!/usr/bin/env python3
"""WordPress + Slider Future mock (CVE-2026-1405). Modes: vuln, patched (route needs a login), other, json400 (generic API)."""
import os
import json
import urllib.request
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("SLIDER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def do_GET(self):
        if self.path == "/?rest_route=/slider-future/v1" and MODE in ("vuln", "patched"):
            return self._send(200, json.dumps({"namespace": "slider-future/v1", "routes": {
                "/slider-future/v1/upload-image": {}}}, separators=(",", ":")).replace("/", "\\/"), "application/json")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self._body(), keep_blank_values=True)

        def reply(code, obj):
            self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

        if MODE != "json400" and (self.path != "/?rest_route=/slider-future/v1/upload-image/" or MODE == "other"):
            return reply(404, {"code": "rest_no_route", "message": "No route was found.", "data": {"status": 404}})
        if MODE == "patched":
            return reply(401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.",
                               "data": {"status": 401}})
        if MODE == "json400":
            return reply(400, {"message": "Bad Request"})
        url = form.get("image_url", [""])[0]
        if not url.startswith(("http://", "https://")):
            return reply(400, {"message": "Invalid image URL."})
        try:
            data = urllib.request.urlopen(url, timeout=5).read()
        except OSError:
            return reply(500, {"message": "Error downloading image."})
        if not data:
            return reply(400, {"message": "Invalid image."})
        reply(200, {"attachment_id": 7, "url": "/wp-content/uploads/x"})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
