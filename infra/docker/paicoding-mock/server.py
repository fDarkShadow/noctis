#!/usr/bin/env python3
"""paicoding mock for CVE-2026-129143.
Modes (PAICODING_MODE): vuln (content returned whatever the read type), login (login-only article),
open_type (only a draft and a read type 2 article, both shown to everyone by the web page), patched (restricted content withheld), public (only public articles),
other (another application)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PAICODING_MODE", "patched")
# id -> (status, read type); 0 offline, 1 online / 0 public, 1 login, 2 timed, 4 paid
ARTICLES = {1: (1, 0), 101: (1, 4)}
if MODE == "login":
    ARTICLES[101] = (1, 1)
if MODE == "open_type":
    ARTICLES[101] = (1, 2)
    ARTICLES[2] = (0, 0)
if MODE == "public":
    ARTICLES[101] = (1, 0)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            return self._send(404, "Not found", "text/plain")
        if self.path == "/":
            return self._send(200, '<title>paicoding</title><a href="/article/detail/101">members</a>', "text/html")
        prefix = "/article/api/data/detail/"
        ident = self.path[len(prefix):] if self.path.startswith(prefix) else ""
        if not ident.isdigit() or int(ident) not in ARTICLES:
            return self._send(200, '{"status":{"code":200404001,"msg":"article not found"},"result":null}')
        status, read_type = ARTICLES[int(ident)]
        restricted = status != 1 or read_type != 0
        article = {"articleId": ident, "title": "Article", "content": "<p>Full text</p>", "sourceUrl": "",
                   "status": status, "readType": read_type, "canRead": None}
        if MODE == "patched" and restricted:
            article["content"] = ""
            article["canRead"] = False
        return self._send(200, json.dumps({"status": {"code": 0, "msg": "OK"}, "result": {"article": article}},
                                          separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
