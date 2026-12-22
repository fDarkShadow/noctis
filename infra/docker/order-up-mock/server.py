#!/usr/bin/env python3
"""Order Up integrations API mock (CVE-2026-24494). Modes: vuln, patched, tarpit, other."""
import os
import json
import re
import time
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("ORDERUP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        raw = self._body()
        if self.path != "/api/integrations/getintegrations" or MODE == "other":
            return self._send(404, "Not found")
        store_id = ""
        if "json" in (self.headers.get("Content-Type") or ""):
            try:
                store_id = str(json.loads(raw).get("store_id", ""))
            except ValueError:
                pass
        else:
            store_id = parse_qs(raw).get("store_id", [""])[0]
        if MODE == "tarpit" and len(store_id) > 1:
            time.sleep(6)
        m = re.match(r"1'; WAITFOR DELAY '0:0:(\d)'--$", store_id)
        if MODE == "vuln" and m:
            time.sleep(int(m.group(1)))
        self._send(200, "[]", "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
