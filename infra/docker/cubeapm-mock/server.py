#!/usr/bin/env python3
"""CubeAPM: public UI configuration on 80/443, log ingestion on 3130.

vuln accepts the empty bulk request; patched (a hypothetical later build) answers 401.
CUBE_NOINGEST=1 closes the ingestion port; CUBE_VERSION overrides the announced build."""
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
OTHER = os.environ.get("MOCK_OTHER", "") == "1"  # another product: nothing may be reported
VERSION = os.environ.get("CUBE_VERSION") or ("nightly-2025-09-01" if VULN else "nightly-2027-02-01")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

class Ui(Handler):
    def do_GET(self):
        if self.path == "/api/frontend/api/v1/config":
            marker = "otherSetting" if OTHER else "newRelicCompatMode"
            return self._send(200, '[{"id":"version","value":"%s"},{"id":"announcements","value":[]},{"id":"%s","value":"modern"}]' % (VERSION, marker))
        self._send(404, "Not found", "text/plain")

class Ingest(Handler):
    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/api/logs/insert/elasticsearch/_bulk":
            return self._send(404, "Not found", "text/plain")
        # the test must never send a document
        if data or not VULN:
            return self._send(401, '{"status":"error"}')
        self._send(200, '{"took":0,"errors":false,"items":[]}')

if __name__ == "__main__":
    if os.environ.get("CUBE_NOINGEST", "") != "1":
        threading.Thread(target=HTTPServer(("0.0.0.0", 3130), Ingest).serve_forever, daemon=True).start()
    serve(Ui, HTTPServer)
