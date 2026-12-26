#!/usr/bin/env python3
"""SeaCMS 12.9 danmaku component mock (CVE-2024-29275).

SEACMS_MODE: vuln (ac=del runs the sleep() given in id), patched (id goes through intval),
slow (every reply takes the same 3 s), echo (reflects the request path).
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SEACMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            self._send(200, self.path, "text/html")
            return
        if url.path != "/js/player/dmplayer/dmku/index.php":
            self._send(404, "Not found", "text/html")
            return
        if MODE == "slow":
            time.sleep(3)
        action = query.get("ac", [""])[0]
        if action == "dm":
            self._send(200, '{"code":23,"name":"%s","danum":0,"danmuku":[]}' % "noctis")
        elif action == "del":
            sleep = re.search(r"sleep\((\d+)\)", query.get("id", [""])[0])
            if MODE == "vuln" and sleep:
                time.sleep(min(int(sleep[1]), 10))
            self._send(200, '{"code":0,"danmuku":[]}')
        else:
            self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
