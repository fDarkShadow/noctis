#!/usr/bin/env python3
# CSGHub portal resolve route (CVE-2026-120426), behaviour recorded from the v2.6.0-ce portal.
# CSG_MODE: vuln, patched (path escaped before it is forwarded), nopublic, catchall (any path is
# the file).
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("CSG_MODE", "patched")
FILE = "*.bin filter=lfs diff=lfs merge=lfs -text\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            return self._send(200, '<script>const CSGHUB_SERVER = "http:\\/\\/hub.example.internal";</script>', "text/html")
        if path == "/api/v1/models":
            data = [] if MODE == "nopublic" else [{"id": 1, "path": "acme/public-model"}]
            return self._send(200, json.dumps({"msg": "OK", "data": data, "total": len(data)}))
        m = re.fullmatch(r"/models/acme/public-model/resolve/main/(.+)", path)
        if m and MODE != "nopublic":
            name = unquote(m.group(1))
            if MODE == "vuln":
                name = name.split("?", 1)[0]
            if name == ".gitattributes" or MODE == "catchall":
                return self._send(200, FILE, "text/plain; charset=utf-8")
        self._send(404, '{"error":"Not Found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
