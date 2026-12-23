#!/usr/bin/env python3
"""MaxSite CMS AJAX dispatcher (CVE-2026-87927). Modes: vuln, patched, catchall."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MAXSITE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    POLLS = '{"error_code":1,"error_description":"no id","resp":""}'

    def do_POST(self):
        if MODE == "catchall":
            return self._send(200, self.POLLS, "text/html")
        prefix = "/index.php/ajax/"
        if not self.path.startswith(prefix) or self.headers.get("X-Requested-With") is None:
            return self._send(404, "", "text/html")
        fn = base64.b64decode(self.path[len(prefix):]).decode()
        if ".." in fn and MODE != "vuln":
            return self._send(404, "", "text/html")
        ok = os.path.normpath(fn) == "plugins/samborsky_polls/ajax-ajax.php"
        self._send(200, self.POLLS if ok else "", "text/html")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
