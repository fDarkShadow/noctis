#!/usr/bin/env python3
"""TS3 Manager mock for CVE-2025-61583: the home page and the socket.io polling login.

TS3_MODE  vuln (hostname echoed unchanged in the error), patched (hostname sanitised as in 2.2.2),
          whitelist (connection refused before resolution),
          legacy (socket.io 2 framing of releases up to 2.0.1, hostname unchanged), other (same replies, another product's home page)
"""
import json
import os
import re
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TS3_MODE", "patched")
QUEUES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session(self):
        url = urlsplit(self.path)
        return url.path, parse_qs(url.query).get("sid", [""])[0]

    def do_GET(self):
        path, sid = self._session()
        if path == "/":
            title = "Other Panel" if MODE == "other" else "TS3 Manager"
            self._send(200, f"<!DOCTYPE html><html><head><title>{title}</title></head><body></body></html>", "text/html")
        elif path != "/socket.io/":
            self._send(404, "Not found")
        elif not sid:
            sid = uuid.uuid4().hex[:20]
            QUEUES[sid] = []
            opened = "0" + json.dumps({"sid": sid, "upgrades": ["websocket"]}, separators=(",", ":"))
            self._send(200, f"{len(opened)}:{opened}2:40" if MODE == "legacy" else opened)
        elif QUEUES.get(sid):
            packet = QUEUES[sid].pop(0)
            self._send(200, f"{len(packet)}:{packet}" if MODE == "legacy" else packet)
        else:
            self._send(400, '{"code":1,"message":"Session ID unknown"}')

    def do_POST(self):
        path, sid = self._session()
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if path != "/socket.io/" or sid not in QUEUES:
            self._send(400, '{"code":1,"message":"Session ID unknown"}')
            return
        if MODE == "legacy":
            prefix, _, data = data.partition(":")
            if prefix != str(len(data)):
                self._send(400, '{"code":3,"message":"Bad request"}')
                return
        if data == "40":
            QUEUES[sid].append('40{"sid":"' + uuid.uuid4().hex[:20] + '"}')
        elif data.startswith("420"):
            host = json.loads(data[3:])[1]["host"]
            if MODE == "patched":
                host = re.sub(r"[^A-Za-z0-9.:-]", "", host)
            message = "TeamSpeak server is not whitelisted" if MODE == "whitelist" else f"getaddrinfo ENOTFOUND {host}"
            QUEUES[sid].append("430" + json.dumps([{"message": message, "connected": False}], separators=(",", ":")))
        self._send(200, "ok", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
