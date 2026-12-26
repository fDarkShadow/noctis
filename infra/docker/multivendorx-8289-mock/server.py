#!/usr/bin/env python3
"""WordPress + MultiVendorX CVE-2024-8289 mock.

MVX_MODE: vuln (4.2.0, empty vendor list), vuln_listed (one vendor), plain (/wp-json not served),
norest (REST API off, vulnerable readme), patched (4.2.1, 401), refused (old readme, 401), legacy (3.8.12, wcmp/v1 refuses), catchall ([] everywhere), other.
"""
import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MVX_MODE", "patched")
PREFIX = os.environ.get("MVX_MODE_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")))

    def _no_route(self):
        self._json(404, {"code": "rest_no_route", "message": "No route was found matching the URL and request method.", "data": {"status": 404}})

    def _target(self):
        """(path below PREFIX, REST route or None, reached through ?rest_route=)"""
        url = urllib.parse.urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return "", None, False
        path = url.path[len(PREFIX):]
        route = urllib.parse.parse_qs(url.query).get("rest_route", [None])[0]
        if route is not None:
            return path, route, True
        if path.startswith("/wp-json/") and MODE != "plain":
            return path, path[len("/wp-json"):], False
        return path, None, False

    def do_GET(self):
        path, route, _ = self._target()
        if MODE == "catchall":
            return self._send(200, "[]")
        if path == "/wp-content/plugins/dc-woocommerce-multi-vendor/readme.txt" and MODE != "other":
            version = {"patched": "4.2.1", "legacy": "3.8.12"}.get(MODE, "4.2.0")
            return self._send(200, "=== MultiVendorX ===\nStable tag: %s\n" % version, "text/plain")
        if route is None or MODE in ("other", "norest"):
            return self._no_route() if route is not None else self._send(404, "Not found", "text/plain")
        if MODE == "legacy":
            if route != "/wcmp/v1/vendors":
                return self._no_route()
            return self._json(401, {"code": "wcmp_rest_cannot_access", "message": "Sorry, you cannot check list vendors.", "data": {"status": 401}})
        if route != "/mvx/v1/vendors":
            return self._no_route()
        if MODE in ("patched", "refused"):
            return self._json(401, {"code": "mvx_rest_cannot_access", "message": "Sorry, you cannot check list vendors.", "data": {"status": 401}})
        return self._json(200, [{"id": 7, "login": "vendor"}] if MODE == "vuln_listed" else [])

if __name__ == "__main__":
    serve(Handler, HTTPServer)
