#!/usr/bin/env python3
"""Elastic Logstash monitoring API detection mock (no CVE).

LSD_MODE:
  vuln     /: JSON node description with version and ephemeral_id
  noeph    /: JSON with "logstash" in the name but no ephemeral_id
  patched  404 everywhere
  echo     every path returns the node description (control must suppress it)
  partial  / answers 200 JSON without logstash / ephemeral_id
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LSD_MODE", "patched")
NODE = ('{"host":"ls01","version":"8.11.1","http_address":"0.0.0.0:9600","id":"6a1d-11","name":"ls01",'
        '"ephemeral_id":"c3a8e0f1","status":"green","snapshot":false,"pipeline":{"workers":4}}')
NOEPH = '{"host":"ls01","version":"7.17.0","name":"logstash-node","status":"green"}'
PARTIAL = '{"status":"ok","version":"1.0"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, NODE)
        if path == "/":
            if MODE == "vuln":
                return self._send(200, NODE)
            if MODE == "noeph":
                return self._send(200, NOEPH)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
