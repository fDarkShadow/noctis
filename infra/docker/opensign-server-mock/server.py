#!/usr/bin/env python3
"""OpenSign server cloud functions.

OPENSIGN_MODE: vuln (2.37.0) | patched (session required) | other (another Parse Server application).
OPENSIGN_PREFIX: "" (server exposed directly) or "/api" (behind the bundled reverse proxy).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OPENSIGN_MODE", "patched")
PREFIX = os.environ.get("OPENSIGN_PREFIX", "")
TOKEN = "?token=eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjF9.bm9jdGlz"
NO_SESSION = {"code": 209, "error": "User is not authenticated."}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == PREFIX + "/" and MODE != "other":
            return self._send(200, "opensign-server is running !!!", "text/html")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        start = PREFIX + "/app/functions/"
        if not self.path.startswith(start):
            return self._send(404, "Not found", "text/plain")
        if self.headers.get("X-Parse-Application-Id") != "opensign":
            return self._send(403, {"error": "unauthorized"})
        fn = self.path[len(start):]
        try:
            params = json.loads(raw or b"{}")
        except ValueError:
            params = {}
        if MODE == "other":
            return self._send(400, {"code": 141, "error": 'Invalid function: "%s"' % fn})
        if fn == "fileupload":
            if MODE == "patched":
                return self._send(400, NO_SESSION)
            return self._send(200, {"result": {"url": str(params.get("url")) + TOKEN}})
        if fn == "getsignedurl":
            if MODE == "patched" or not (params.get("docId") or params.get("templateId")):
                return self._send(400, NO_SESSION)
            return self._send(200, {"result": str(params.get("url")) + TOKEN})
        if fn == "declinedoc":
            if MODE == "patched":
                return self._send(400, NO_SESSION)
            return self._send(404, {"code": 101, "error": "Object not found."})
        self._send(400, {"code": 141, "error": 'Invalid function: "%s"' % fn})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
