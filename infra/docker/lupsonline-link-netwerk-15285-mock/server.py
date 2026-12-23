#!/usr/bin/env python3
"""SEO Flow by LupsOnline CVE-2025-15285: create-post REST route. SEOFLOW_OTHER=1: a site without the plugin."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("SEOFLOW_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if os.environ.get("SEOFLOW_OTHER") == "1" or self.path != "/?rest_route=/lupsonlinelinknetwerk/blog":
            return self._send(404, '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}', "application/json")
        if VULN:
            return self._send(500, '{"code":400,"message":"Param \'title\' missing","data":null}', "application/json")
        self._send(401, '{"code":"unauthorized","message":"Invalid API key","data":{"status":401}}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
