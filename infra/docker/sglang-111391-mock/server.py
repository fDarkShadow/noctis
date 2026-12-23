#!/usr/bin/env python3
"""SGLang debug dumper mock. Patched answers like a server that asks for the admin key."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("SGLANG_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
JSON = "application/json"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if VARIANT == "other":
            return self._send(200, '{"status":"ok","config":{}}', JSON)
        if self.command == "POST" and self.path == "/dumper/get_state":
            if not VULN:
                return self._send(401, '{"error":"Unauthorized"}', JSON)
            return self._send(200, '[{"config": {"enable": false, "filter": null, "enable_output_file": true, "enable_value": true}, "dump_index": 0, "step": 0}]', JSON)
        self._send(404, "Not found")

    do_GET = do_POST = do_PUT = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
