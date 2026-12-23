#!/usr/bin/env python3
"""Semantic MediaWiki smwtask API (CVE-2026-116890), under SMW_DIR (default the web root).

SMW_MODE=vuln     table-statistics answers anonymous requests
SMW_MODE=patched  permissiondenied, as from 7.3.0
SMW_MODE=plain    a MediaWiki without Semantic MediaWiki
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SMW_MODE", "patched")
DIR = os.environ.get("SMW_DIR", "")

STATS = {"task": {"list": {
    "smw_object_ids": {"total_row_count": 312, "last_id": 340, "duplicate_count": 0},
    "smw_query_links": {"total_row_count": 4},
    "meta": {"query_time": 0.01, "snapshot_date": "2026-01-01 00:00:00"},
}, "time": "2026-01-01 00:00:00"}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if self.path != DIR + "/api.php":
            return self._send(404, {"error": {"code": "notfound"}})
        if form.get("action") != ["smwtask"] or MODE == "plain":
            return self._send(200, {"error": {"code": "badvalue", "info": "Unrecognized value for parameter \"action\"."}})
        if form.get("token") != ["+\\"]:
            return self._send(200, {"error": {"code": "badtoken", "info": "Invalid CSRF token."}})
        if MODE != "vuln" or form.get("task") != ["table-statistics"]:
            return self._send(200, {"error": {"code": "permissiondenied", "info": "Permission denied."}})
        return self._send(200, STATS)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
