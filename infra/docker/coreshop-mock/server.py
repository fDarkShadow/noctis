#!/usr/bin/env python3
"""CoreShop goods list mock (CVE-2026-119655 Good, CVE-2026-119656 Agent).

CORESHOP_MODE  vuln (order reaches ORDER BY) | patched (order ignored) | broken (every query fails)
               | flaky (fixed shop whose queries fail from the second one on)"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CORESHOP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    calls = 0

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        req = json.loads(self.rfile.read(length) or b"{}")
        if self.path.lower() not in ("/api/good/getgoodspagelist", "/api/agent/getgoodspagelist"):
            self._send(404, "")
            return
        order = req.get("order") or ""
        Handler.calls += 1
        failed = MODE == "broken" or (MODE == "flaky" and Handler.calls > 1) or (MODE == "vuln" and "union all select 2" in order and "1=0" not in order)
        self._send(200, json.dumps({"methodDescription": None, "otherData": None, "status": not failed,
                                    "msg": "error" if failed else "ok", "data": {}}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
