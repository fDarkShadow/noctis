#!/usr/bin/env python3
"""CyberPanel mock for CVE-2024-51568: the request filter of CyberCP/secMiddleware.py on POST /.

CYBERPANEL_MODE:
  vuln     filter without "&" (before 2.3.5): an ampersand reaches the CSRF check
  patched  filter with "&"
  other    unrelated server whose CSRF check rejects every POST (must stay clean)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CYBERPANEL_MODE", "patched")
MSG = ("Data supplied is not accepted, following characters are not allowed in the input "
       "` $ & ( ) [ ] { } ; : \u2018 < >.")
CSRF = "<h1>Forbidden <span>(403)</span></h1><p>CSRF verification failed. Request aborted.</p>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(200, "<title> Login - CyberPanel </title>")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
        if MODE == "other" or self.path != "/":
            return self._send(403, CSRF)
        try:
            values = [v for v in json.loads(raw).values() if isinstance(v, str)]
        except (ValueError, AttributeError):
            values = []
        blocked = "()&" if MODE != "vuln" else "()"
        if any(c in v for v in values for c in blocked):
            return self._send(200, json.dumps({"error_message": MSG, "errorMessage": MSG}))
        self._send(403, CSRF)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
