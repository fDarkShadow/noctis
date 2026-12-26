#!/usr/bin/env python3
"""WordPress + REST API TO MiniProgram comment list mock (CVE-2024-8484).

MP_MODE: vuln (4.7.1), nocomment (4.7.1, no comment), patched (4.7.6: order checked, readme tag still 4.7.1),
catchall (same filled list whatever the order), other (no plugin).
"""
import json
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")))

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        query = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        if url.path == "/wp-content/plugins/rest-api-to-miniprogram/readme.txt" and MODE != "other":
            entry = "= 4.7.6=\n* Fix.\n\n" if MODE == "patched" else ""
            body = "=== REST API TO MiniProgram ===\nStable tag: 4.7.1\n\n== Changelog ==\n\n%s= 4.7.1=\n* Release.\n" % entry
            return self._send(200, body, "text/plain")
        route = query.get("rest_route")
        if route == "/wp/v2/comments" and MODE != "other":
            return self._json(200, [] if MODE == "nocomment" else [{"id": 3, "post": 7, "parent": 0}])
        if route != "/watch-life-net/v1/comment/getcomments" or MODE == "other":
            return self._json(404, {"code": "rest_no_route", "data": {"status": 404}})
        order = query.get("order") or "asc"
        if MODE == "patched" and order not in ("asc", "desc"):
            return self._json(500, {"code": "error", "message": "order", "data": {"status": 500}})
        rows = [] if MODE == "nocomment" or query.get("postid") != "7" else [{"id": "3", "content": "hello", "child": []}]
        limit = re.search(r"limit 0,(\d+)#$", order)
        if limit and MODE != "catchall":
            rows = rows[:int(limit.group(1))]
        self._json(200, {"code": "success", "message": "ok", "status": "200", "data": rows})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
