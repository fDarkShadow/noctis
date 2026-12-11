#!/usr/bin/env python3
"""Plixer Scrutinizer web console mock (/d4d/uploader.php, CVE-2012-2627).

SCRUTINIZER_MODE:
  vuln     - Scrutinizer < 9.5.0: /d4d/uploader.php stores the "uploadedfile"
             part without a session and answers {"success":1,"file_name":"<name>"}
             (reply shape from Trustwave TWSL2012-014). Nothing is written to disk.
  patched  - 9.5.0+: the uploader requires a login session; unauthenticated
             callers get {"success":0,...} that still echoes the file name.
  (CVE-2012-2962, /d4d/statusFilter.php?commonJson=protList&q=...)
  vuln     - also: Scrutinizer < 9.5.2 splices q into a SQL string; a
             "' union select 0,<expr>" in q returns <expr> in the JSON list.
             Only the hex-literal form (0x...) is emulated, nothing else.
  patched  - also: 9.5.2+ binds q, the list is empty.
  echo     - also: reflects the raw q value (reflector; must not match).
  blanket  - canned responder: every request gets the advisory's sample success
             reply for a fixed name (the feed's per-run name check must not match).
"""
import json
import os
import re
from urllib.parse import parse_qs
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
        if path == "/d4d/statusFilter.php":
            self._status_filter()
            return
        if path in ("/", "/index.html"):
            self._send(200, LOGIN_PAGE)
            return
        self._send(404, "Not Found")

    def _status_filter(self):
        qs = parse_qs(self.path.partition("?")[2], keep_blank_values=True)
        if qs.get("commonJson", [""])[0] != "protList":
            self._send(404, "Not Found")
            return
        q = qs.get("q", [""])[0]
        rows = [{"id": "6", "name": "tcp"}, {"id": "17", "name": "udp"}]
        if MODE == "echo":
            rows = [{"id": "0", "name": q}]
        elif MODE == "vuln":
            m = re.search(r"'\s*union\s+select\s+0\s*,\s*0x([0-9a-fA-F]+)\s*'?\s*--\s",
                          q, re.I)
            if m:
                rows = [{"id": "0", "name": bytes.fromhex(m.group(1)).decode("latin-1")}]
        self._send(200, json.dumps(rows, separators=(",", ":")), "application/json")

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
