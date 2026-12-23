#!/usr/bin/env python3
"""Notification Master mock for CVE-2026-28153.

NTFM_MODE: vuln (1.7.1 with one notification), empty (1.7.1 without any), patched (1.8.0), hidden
(1.7.1 with the REST API disabled), other (every request answers an empty list), inactive (1.7.1 files
present, plugin deactivated).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NTFM_MODE", "patched")
VERSION = "1.8.0" if MODE == "patched" else "1.7.1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        body = (body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if MODE == "other":
            return self._send(200, "[]")
        if url.path == "/" and route:
            if MODE == "hidden":
                return self._send(401, {"code": "rest_not_logged_in", "data": {"status": 401}})
            if route != "/wp/v2/ntfm_notification" or MODE == "inactive":
                return self._send(404, {"code": "rest_no_route", "data": {"status": 404}})
            if MODE == "patched":
                return self._send(401, {"code": "rest_forbidden", "data": {"status": 401}})
            if MODE == "empty":
                return self._send(200, "[]")
            return self._send(200, [{"id": 4, "type": "ntfm_notification", "connections": {
                "abc": {"integration": "webhook", "settings": {"url": "https://hooks.example/x"}}}}])
        if url.path == "/wp-content/plugins/notification-master/readme.txt":
            return self._send(200, "=== Notification Master - Real-Time WordPress Notifications ===\n"
                              "Stable tag: %s\n" % VERSION, "text/plain")
        self._send(404, "Not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
