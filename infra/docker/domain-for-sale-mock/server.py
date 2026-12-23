#!/usr/bin/env python3
"""Domain For Sale GET /?rest_route=/domain-for-sale/v1/dashboard. DFS_MODE: vuln (3.5.1) | patched (3.5.2) | other"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("DFS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        route = parse_qs(urlsplit(self.path).query).get("rest_route", [""])[0]
        if route != "/domain-for-sale/v1/dashboard":
            return self._json(404, {"code": "rest_no_route", "data": {"status": 404}})
        if MODE == "other":
            return self._json(200, {"stats": {"visits": 3}})
        if MODE != "vuln":
            return self._json(401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.", "data": {"status": 401}})
        self._json(200, {"stats": {"total_domains": 1, "total_listings": 0, "total_offers": 0, "total_impressions": 0},
                         "chart": {}, "domain_performance": [], "version": "3.5.1"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
