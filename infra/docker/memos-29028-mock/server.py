#!/usr/bin/env python3
"""Memos mock (CVE-2024-29028): public status and the /o/get/httpmeta fetcher.

MEMOS_MODE  vuln (0.16.0, /api/v1/status), old (0.13.2, /api/status), ancient (0.8.0, no customizedProfile),
            otherport (0.16.0 not listening on 5230), patched (0.16.1: the route answers with the web page),
            other (another application with a status resource and a page-title service).
"""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MEMOS_MODE", "patched")
VERSION = {"ancient": "0.8.0", "old": "0.13.2", "patched": "0.16.1"}.get(MODE, "0.16.0")
STATUS = "/api/status" if MODE in ("old", "ancient") else "/api/v1/status"
PAGE = b"<!DOCTYPE html><html><head><title>Memos</title></head><body></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, {"profile": {"version": "0.16.0"}, "title": "Memos"})
        if url.path == STATUS:
            profile = {"mode": "prod", "version": VERSION}
            status = {"host": None, "profile": profile, "customizedProfile": {"name": "memos"}}
            if MODE == "ancient":
                status = {"host": None, "profile": profile, "allowSignUp": False, "additionalStyle": ""}
            return self._send(200, {"data": status} if MODE in ("old", "ancient") else status)
        if url.path == "/o/get/httpmeta" and MODE != "patched":
            target = parse_qs(url.query).get("url", [""])[0]
            parts = urlsplit(target)
            if parts.hostname == "127.0.0.1" and parts.path == "/":
                # the real server reaches its own page here; the mock answers for it
                ok = parts.port == 5230 and MODE != "otherport"
            else:
                try:
                    urllib.request.urlopen(target, timeout=5).read()
                except OSError:
                    pass
                ok = False
            if not ok:
                return self._send(406, {"message": "Failed to get website meta with url: " + target})
            meta = {"title": "Memos", "description": "", "image": ""}
            return self._send(200, {"data": meta} if MODE in ("old", "ancient") else meta)
        self._send(200, PAGE, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
