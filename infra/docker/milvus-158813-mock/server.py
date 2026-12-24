#!/usr/bin/env python3
# Milvus management port. vuln: 2.6.24; patched: 2.6.25; older: 2.6.15; blocked: affected version, route not served.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("MILVUS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        version = {"patched": "2.6.25", "older": "2.6.15"}.get(MODE, "2.6.24")
        if self.path == "/metrics" and MODE != "other":
            self._send(200, 'milvus_build_info{built="x",git_commit="08c637c143",version="%s"} 1\n' % version)
        elif self.path == "/management/config/alter" and MODE in ("vuln", "older", "other"):
            self._send(405, '{"msg":"Method not allowed, use POST"}', "application/json")
        else:
            self._send(404, "404 page not found\n")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
