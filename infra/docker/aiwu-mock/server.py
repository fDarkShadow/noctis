#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

from urllib.parse import parse_qs

VULN = os.environ.get("AIWU_MODE", "patched") == "vuln"
# "other": a site where another handler reports its own error
OTHER = os.environ.get("MOCK_VARIANT") == "other"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace"))
        if self.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif OTHER:
            self._send(200, '{"success":false,"data":"Unknown id=999999999"}', "application/json")
        elif VULN and form.get("action") == ["getCurrentTaskResults"] and form.get("pl") == ["waic"]:
            self._send(200, '{"code":0,"error":true,"errors":["Not fount task id=%s"],"messages":[],"html":"",'
                       '"data":[],"recordsFiltered":0,"recordsTotal":0,"draw":0,"task":false,"actions":false}'
                       % form["task_id"][0], "application/json")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
