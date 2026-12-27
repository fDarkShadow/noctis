#!/usr/bin/env python3
"""Mock of WordPress with NextGEN Gallery (CVE-2024-3097).

NGG_MODE: vuln (3.59), patched (3.59.1, route refused), plain (3.59 without /wp-json),
norest (3.59, REST disabled), hardened (3.59 readme, route refused),
inactive (3.59 files, plugin deactivated), other (another plugin).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("NGG_MODE", "patched")
ROUTE = "/ngg/v1/admin/block/image/999999999/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/nextgen-gallery/readme.txt":
            name = "Another Product" if MODE == "other" else "WordPress Gallery Plugin - NextGEN Gallery"
            ver = "3.59.1" if MODE == "patched" else "3.59"
            self._send(200, "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= V%s - 03.14.2024 =\n* notes\n" % (name, ver, ver), "text/plain")
            return
        pretty = url.path == "/wp-json" + ROUTE and MODE != "plain"
        query = url.path == "/" and parse_qs(url.query).get("rest_route") == [ROUTE]
        if (pretty or query) and MODE == "inactive":
            self._send(404, json.dumps({"code": "rest_no_route", "message": "No route was found",
                       "data": {"status": 404}}, separators=(",", ":")), "application/json")
        elif not (pretty or query) or MODE in ("norest", "other"):
            self._send(404, "Not found")
        elif MODE in ("patched", "hardened"):
            self._send(401, json.dumps({"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.",
                       "data": {"status": 401}}, separators=(",", ":")), "application/json")
        else:
            self._send(404, json.dumps({"code": "invalid_image_id", "message": "Invalid image ID",
                       "data": {"status": 404}}, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
