#!/usr/bin/env python3
"""Trellix ESM front end and its internal Snowservice API.

vuln: /rs/..;/Snowservice/ reaches the API; a backquoted curl in a process name is "run" (URL fetched).
blind: the API is reachable but nothing is run.
patched: the "..;" path is refused.
catchall: every path answers 405.
"""
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("ESM_MODE", "patched")
API = "/rs/..;/Snowservice/SnowflexAdminServices/"
ACTIONS = ("CreateNode", "ManageNode")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _action(self):
        if MODE == "patched" or not self.path.startswith(API):
            return None
        name = self.path[len(API):]
        return name if name in ACTIONS else None

    def do_GET(self):
        if MODE == "catchall" or self._action():
            return self._send(405, "Method Not Allowed", [("Allow", "POST, OPTIONS")])
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            return self.do_GET()
        action = self._action()
        if not action:
            return self._send(404, "Not found")
        if MODE == "vuln" and action == "ManageNode":
            try:
                names = [p["name"] for p in json.loads(data)["processes"]]
            except (ValueError, KeyError, TypeError):
                return self._send(400, "Bad request")
            for name in names:
                m = re.match(r"`curl [^`]*?(http://[^ `]+)`", name)
                if m:
                    try:
                        urllib.request.urlopen(m.group(1), timeout=5).read()
                    except OSError:
                        pass
        self._send(200, "{}")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
