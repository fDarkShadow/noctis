#!/usr/bin/env python3
"""Mock of the Log2Space self-care API for CVE-2025-56450.

LOG2SPACE_MODE  "vuln" runs the SLEEP() of an injected lead_id (form body), "vulnjson" the same with a JSON body,
                "patched" binds the value, "slow" answers every request late
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("LOG2SPACE_MODE", "patched")
INJECTION = re.compile(r"^1' AND \(SELECT x FROM \(SELECT\(SLEEP\((\d)\)\)x\)y\)-- -$")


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
        self._send(404, "{}")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != "/l2s/api/selfcareLeadHistory":
            self._send(404, "{}")
            return
        lead = ""
        kind = self.headers.get("Content-Type", "")
        if MODE == "vulnjson" and kind == "application/json":
            lead = json.loads(raw).get("lead_id", "")
        elif MODE == "vuln" and kind == "application/x-www-form-urlencoded":
            lead = parse_qs(raw).get("lead_id", [""])[0]
        found = INJECTION.match(lead)
        if found:
            time.sleep(int(found.group(1)))
        elif MODE == "slow":
            time.sleep(6)
        self._send(200, '{"status":true,"data":[]}')


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    serve(Handler, Server)
