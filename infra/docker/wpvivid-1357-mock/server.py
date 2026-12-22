#!/usr/bin/env python3
"""WPvivid send_to_site mock (CVE-2026-1357).

WPVIVID_MODE:
  vuln      an active receive key; the all-zero-key message is accepted (0.9.123 readme)
  patched   the undecryptable key is rejected (0.9.124 readme)
  nokey     0.9.123 without a receive key: send_to_site answers an empty body
  catchall  every POST answers success/continue (the random-key control must suppress the finding)
"""
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPVIVID_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")

    def do_GET(self):
        if self.path == "/wp-content/plugins/wpvivid-backuprestore/readme.txt":
            ver = "0.9.124" if MODE == "patched" else "0.9.123"
            self._send(200, "=== Migration, Backup, Staging - WPvivid Backup & Migration ===\nStable tag: %s\n" % ver, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = parse_qs(self._body())
        content = data.get("wpvivid_content", [""])[0]
        if data.get("wpvivid_action", [""])[0] != "send_to_site" or MODE == "nokey":
            self._send(200, "")
        elif MODE == "catchall" or (MODE == "vuln" and content == "MDAxQTAwMDAwMDAwMDAwMDAwNzB2fmRyQoVKt2Uc2MJUyI8GWZmm93Q/xGnh04RUwAKMvMvGI9peHehBhnommz9kC2ucGjZRMuaIi4LYP14zRbk2WVtw4HRdOHe/Cw5l/YDdkEFpb+B5y0kYUFu+llvZHJBQ0Tk5bmnMD6V9AOoN9TCl"):
            self._send(200, '{"result":"success","op":"continue"}')
        else:
            self._send(200, '{"result":"failed","error":"The key is invalid."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
