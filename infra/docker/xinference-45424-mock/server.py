#!/usr/bin/env python3
# Mock of Xinference for CVE-2025-45424. XINFERENCE_MODE:
#   vuln     1.3.1.post1 without authentication
#   patched  1.4.0 without authentication
#   auth     1.3.1.post1 with authentication on
#   catchall every path answers 200 with the request line
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("XINFERENCE_MODE", "patched")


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
        if MODE == "catchall":
            return self._send(200, f"<title>Xinference</title> {self.path}", "text/html")
        auth = MODE == "auth"
        if self.path == "/v1/cluster/auth":
            return self._send(200, json.dumps({"auth": auth}, separators=(",", ":")))
        if self.path == "/v1/cluster/version":
            version = "1.4.0" if MODE == "patched" else "1.3.1.post1"
            return self._send(200, json.dumps({"full-revisionid": "2ef99fbb5450a76a6ba07a909f58b8c2e4c22a28",
                                               "version": version}, separators=(",", ":")))
        if self.path == "/ui/":
            return self._send(200, "<!doctype html><html><head><title>Xinference</title></head></html>", "text/html")
        if self.path == "/v1/models":
            if auth:
                return self._send(401, '{"detail":"Not authenticated"}')
            return self._send(200, '{"object":"list","data":[]}')
        return self._send(404, '{"detail":"Not Found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
