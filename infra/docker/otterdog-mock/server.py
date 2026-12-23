#!/usr/bin/env python3
"""otterdog GitHub webhook receiver (CVE-2026-123870). Nothing is evaluated: outcomes are simulated.

OTTERDOG_MODE=vuln accepts unsigned events and answers 500 when the workflow_job action divides by
zero; patched asks for a signature (400). OTTERDOG_VARIANT=quote500 is another server that fails on
any quote in the action.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("OTTERDOG_MODE", "patched") == "vuln"
QUOTE500 = os.environ.get("OTTERDOG_VARIANT", "") == "quote500"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/github-webhook/receive":
            return self._send(404)
        if not (VULN or QUOTE500):
            return self._send(400, b"Missing header: X-Hub-Signature")
        try:
            action = str(json.loads(raw).get("action"))
        except ValueError:
            return self._send(400)
        if (QUOTE500 and "'" in action) or action == "' + str(1/0) + '":
            return self._send(500, b"Internal Server Error")
        return self._send(204)

    def do_GET(self):
        self._send(405 if self.path == "/github-webhook/receive" else 404)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
