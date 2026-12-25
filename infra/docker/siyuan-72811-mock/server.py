#!/usr/bin/env python3
"""SiYuan publish port mock for CVE-2026-72811.

SIYUAN_MODE: vuln (3.7.2, keyword reaches SQL), patched (3.8.0), echo (3.8.0, returns the document
whatever the keyword, control), other (not SiYuan).
SIYUAN_EMPTY=1: no notebook visible to readers."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SIYUAN_MODE", "patched")
VERSION = "3.7.2" if MODE == "vuln" else "3.8.0"
NB = "20261225000000-noctisn"
DOC = {"id": "20261225000001-noctisd", "path": "/20261225000001-noctisd.sy", "name": "alpha.sy"}
INJECT = re.compile(r"^zz' AND 0 UNION SELECT .*CASE WHEN (\d+)\*(\d+)=(\d+) THEN '([^']*)' ELSE '' END.*'alpha','alpha','alpha',.* -- $")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def _ok(self, data):
        self._send(200, json.dumps({"code": 0, "msg": "", "data": data}, separators=(",", ":")))

    def do_POST(self):
        path = urlsplit(self.path).path
        raw = self._body()
        if MODE == "other":
            return self._send(404, "Not found", "text/plain")
        empty = os.environ.get("SIYUAN_EMPTY") == "1"
        if path == "/api/system/version":
            return self._ok(VERSION)
        if path == "/api/notebook/lsNotebooks":
            return self._ok({"notebooks": [] if empty else [{"id": NB, "name": "Notes"}]})
        if path == "/api/filetree/listDocsByPath":
            return self._ok({"box": NB, "path": "/", "files": [] if empty else [DOC]})
        if path == "/api/ref/getBacklink2":
            req = json.loads(raw or "{}")
            mentions = []
            m = INJECT.match(req.get("mk", ""))
            hit = MODE == "echo" or (MODE == "vuln" and m and int(m[1]) * int(m[2]) == int(m[3]) and m[4] == DOC["id"])
            if hit:
                mentions = [{"id": DOC["id"], "box": NB, "name": "alpha", "count": 1}]
            return self._ok({"backlinks": [], "backmentions": mentions})
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
