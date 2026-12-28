#!/usr/bin/env python3
# OpenTelemetry Collector awsfirehosereceiver: access key check of 0.107.0 (vuln) and 0.108.0 (patched).
# OTEL_MODE: vuln | patched | vuln_nokey (0.107.0, no key configured) | patched_nokey (0.108.0, no key).
import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OTEL_MODE", "patched")
KEY = "labkey-123456"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, rid, error):
        body = json.dumps({"requestId": rid, "timestamp": int(time.time() * 1000), "errorMessage": error},
                          separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        rid = self.headers.get("X-Amz-Firehose-Request-Id", "")
        if not rid:
            return self._send(400, "", "missing request id in header")
        given = self.headers.get("X-Amz-Firehose-Access-Key", "")
        if MODE == "vuln":
            refused = given != "" and given != KEY
        elif MODE == "vuln_nokey":
            refused = given != ""
        elif MODE == "patched_nokey":
            refused = False
        else:
            refused = given != KEY
        if refused:
            return self._send(401, rid, "invalid firehose access key")
        return self._send(400, rid, "missing request id in body")

    def do_GET(self):
        self.do_POST()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
