#!/usr/bin/env python3
"""Zenith Satellite Tracker api/sat_proxy.php mock (CVE-2025-56563), replies as the script builds them.

ZENITH_MODE: vuln, patched (loopback refused), other (answers 200 JSON errors but is not the script).
The vuln mode really fetches http URLs, like the script.
"""
import json
import os
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ZENITH_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path != "/api/sat_proxy.php":
            return self._json(404, {"error": "Not found"})
        if MODE == "other":
            return self._json(200, {"error": "Connection error: could not connect"})
        address = urllib.parse.parse_qs(url.query).get("address", [""])[0]
        if not address:
            return self._json(200, {"error": "Missing required parameter: address"})
        if "://" not in address:
            address = "http://" + address
        if MODE == "patched" and ("?" in address or "#" in address):
            return self._json(400, {"error": "Invalid URL", "success": False})
        if MODE == "patched":
            return self._json(400, {"error": "URL host is not allowed", "success": False})
        try:
            urllib.request.urlopen(address + "/status", timeout=5).read()
        except OSError:
            host = urllib.parse.urlsplit(address).netloc
            return self._json(200, {"error": "Connection error: Failed to connect to %s" % host, "success": False})
        return self._json(200, {"error": "Invalid response format: Syntax error", "success": False})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
