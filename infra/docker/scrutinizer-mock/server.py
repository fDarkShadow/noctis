#!/usr/bin/env python3
"""Plixer Scrutinizer web console mock (/d4d/uploader.php, CVE-2012-2627).

SCRUTINIZER_MODE:
  vuln     - Scrutinizer < 9.5.0: /d4d/uploader.php stores the "uploadedfile"
             part without a session and answers {"success":1,"file_name":"<name>"}
             (reply shape from Trustwave TWSL2012-014). Nothing is written to disk.
  patched  - 9.5.0+: the uploader requires a login session; unauthenticated
             callers get {"success":0,...} that still echoes the file name.
  blanket  - canned responder: every request gets the advisory's sample success
             reply for a fixed name (the feed's per-run name check must not match).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SCRUTINIZER_MODE", "patched")
LOGIN_PAGE = "<html><head><title>Scrutinizer</title></head><body>Login</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "PHP/5.3.3")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n > 0 else b""

    def do_GET(self):
        path = self.path.partition("?")[0]
        if MODE == "blanket":
            self._send(200, '{"success":1,"file_name":"trustwave.txt"}')
            return
        if path in ("/", "/index.html"):
            self._send(200, LOGIN_PAGE)
            return
        self._send(404, "Not Found")

    def do_POST(self):
        path = self.path.partition("?")[0]
        body = self._body()
        if MODE == "blanket":
            self._send(200, '{"success":1,"file_name":"trustwave.txt"}')
            return
        if path != "/d4d/uploader.php":
            self._send(404, "Not Found")
            return
        m = re.search(rb'name="uploadedfile"; filename="([^"]*)"', body)
        name = m.group(1).decode("latin-1") if m else ""
        if MODE == "vuln" and name:
            self._send(200, json.dumps({"success": 1, "file_name": name},
                                       separators=(",", ":")))
            return
        self._send(200, json.dumps({"success": 0, "file_name": name,
                                    "error": "Session expired, please log in"},
                                   separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
