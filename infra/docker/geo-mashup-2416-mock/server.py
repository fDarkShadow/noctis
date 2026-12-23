#!/usr/bin/env python3
"""Geo Mashup CVE-2026-2416: admin-ajax location query with an ORDER BY injection.

GEOMASHUP_EMPTY=1: no geotagged post (nothing to sort, so no delay). GEOMASHUP_OTHER=1: another site."""
import os
import json
import re
import time
from urllib.parse import parse_qs, urlparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("GEOMASHUP_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if os.environ.get("GEOMASHUP_OTHER") == "1":
            return self._send(200, "<html><title>Blog</title></html>", "text/html")
        if url.path == "/wp-content/plugins/geo-mashup/readme.txt":
            version = "1.13.17" if VULN else "1.13.18"
            return self._send(200, f"=== Geo Mashup ===\nContributors: cyberhobo\nStable tag: {version}\n")
        if url.path == "/wp-admin/admin-ajax.php" and query.get("action") == ["geo_mashup_query"]:
            objects = [] if os.environ.get("GEOMASHUP_EMPTY") == "1" else [{"object_name": "post", "object_id": "7", "title": "Lyon", "lat": "45.7", "lng": "4.8"}]
            pause = re.fullmatch(r"\(SELECT SLEEP\((\d+)\)\)", query.get("sort", [""])[0])
            if VULN and objects and pause:
                time.sleep(min(int(pause.group(1)), 10))
            return self._send(200, json.dumps({"objects": objects}, separators=(",", ":")), "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
