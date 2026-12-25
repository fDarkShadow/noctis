#!/usr/bin/env python3
"""DbGate mock for CVE-2026-47668. Modes: vuln (7.1.8), patched (7.1.9), login (7.1.8 behind a
login: no anonymous token)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DBGATE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def _json(self, code, data):
        self._send(code, json.dumps(data), "application/json")

    def do_GET(self):
        self._send(200, "<html><title>DbGate</title></html>", "text/html")

    def do_POST(self):
        body = self._body()
        if self.path == "/config/get":
            version = "7.1.9" if MODE == "patched" else "7.1.8"
            self._json(200, {"runAsPortal": False, "allowShellScripting": False, "version": version})
        elif self.path == "/auth/login":
            if MODE == "login":
                self._json(200, {"error": "Login not allowed"})
            else:
                self._json(200, {"accessToken": "mock.anonymous.token"})
        elif self.path == "/runners/start":
            if MODE == "login" or self.headers.get("Authorization") != "Bearer mock.anonymous.token":
                self._send(401, "Unauthorized")
                return
            names = [c.get("functionName") for c in json.loads(body)["script"]["commands"]]
            if MODE == "patched":
                self._json(500, {"apiErrorMessage": "DBGM-00000 Invalid functionName: " + str(names[0])})
            else:
                self._json(500, {"apiErrorMessage": "functionName.match is not a function"})
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
