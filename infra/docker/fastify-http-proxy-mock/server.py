#!/usr/bin/env python3
# @fastify/http-proxy at prefix /api (CVE-2026-85124), answers recorded from 11.6.1 and 11.6.2 with
# @fastify/reply-from 12.6.2. FHP_MODE: vuln, patched, waf (a front filter refuses backslashes),
# allguard (every path under the prefix gets the guard error), other (plain server).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("FHP_MODE", "patched")
GUARD = '{"statusCode":400,"error":"Bad Request","message":"source/request contain invalid characters"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "other" or not path.startswith("/api/"):
            return self._send(404, "Not found")
        if MODE == "allguard":
            return self._send(400, GUARD, "application/json")
        segments = unquote(path).split("/")
        if ".." in segments:
            return self._send(400, GUARD, "application/json")
        if "\\" in path:
            if MODE == "waf":
                return self._send(403, "Forbidden")
            if MODE == "patched" and ".." in path.replace("\\", "/").split("/"):
                return self._send(400, GUARD, "application/json")
        self._send(404, "Cannot GET /internal" + path[4:])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
