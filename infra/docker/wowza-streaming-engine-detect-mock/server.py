#!/usr/bin/env python3
"""Wowza Streaming Engine detection mock (no CVE).

WSE_MODE:
  vuln     every reply carries "Server: WowzaStreamingEngine/4.8.20+1"
  patched  "Server: Apache"
  echo     "Server: Apache", body mentions WowzaStreamingEngine (the body must not count)
  partial  "Server: NotWowzaStreamingEngine-proxy" (the name must start the header value)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WSE_MODE", "patched")
SERVER = {
    "vuln": "WowzaStreamingEngine/4.8.20+1",
    "patched": "Apache",
    "echo": "Apache",
    "partial": "NotWowzaStreamingEngine-proxy",
}.get(MODE, "Apache")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def do_GET(self):
        body = "WowzaStreamingEngine" if MODE == "echo" else ""
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
