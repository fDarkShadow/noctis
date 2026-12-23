#!/usr/bin/env python3
"""crontab-ui 0.4.2 home page mock (CVE-2026-72589, CVE-2026-72590).

CRONTABUI_MODE: vuln (no authentication), patched (basic auth), other (another application's page).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CRONTABUI_MODE", "patched")
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Crontab UI</title></head><body>
<textarea class="form-control" rows="3" id="env_vars"></textarea>
<form id="import_form" enctype="multipart/form-data" action="import" method="post" style="display:none"></form>
</body></html>"""
OTHER = "<!doctype html><html><head><title>Dashboard</title></head><body><p>Crontab UI docs</p></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "patched":
            self._send(401, "", {"WWW-Authenticate": 'Basic realm="Restricted Area"'})
        elif self.path != "/":
            self._send(404, "Not found")
        else:
            self._send(200, PAGE if MODE == "vuln" else OTHER)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
