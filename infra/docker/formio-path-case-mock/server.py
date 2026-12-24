#!/usr/bin/env python3
"""Form.io mock for CVE-2025-67718: path keywords checked case-sensitively."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("FORMIO_MODE", "patched") == "vuln"
MODE = os.environ.get("MODE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ctype="application/json", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = self.path.split("?")[0].strip("/").split("/")
        items = {"Range-Unit": "items", "Content-Range": "0-0/1"}
        records = '[{"_id":"000000000000000000000001"}]'
        if MODE == "other":
            if parts[-1] == "Submission":
                self._send(200, records, headers=items)
            else:
                self._send(401, "Unauthorized", "text/plain")
        elif len(parts) != 2 or parts[0] not in ("user", "admin"):
            self._send(400, "Invalid alias", "text/html")
        elif MODE == "public":
            self._send(200, records, headers=items)
        elif parts[1] == "Submission" and VULN and (MODE != "adminonly" or parts[0] == "admin"):
            # several records: Form.io answers 206 when the limit cuts the list
            self._send(206 if MODE == "adminonly" else 200, records, headers=items)
        else:
            self._send(401, "Unauthorized", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
