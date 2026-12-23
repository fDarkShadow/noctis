#!/usr/bin/env python3
"""Netcore NBR100V2 /ubus mock (CVE-2026-101000), rpcd uci set permission replies.

NETCORE_MODE: vuln (the anonymous session may write wificfg, system, auto_update), patched
(no write at all), other (answers result 4 to every request).
NETCORE_RPCD=old: a permitted write to a missing section answers 0 (rpcd before August 2018).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NETCORE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            request = json.loads(raw)
            config = request["params"][3]["config"]
            ident = int(request["id"])
        except (ValueError, KeyError, IndexError, TypeError):
            return self._send(400, "{}")
        if self.path != "/ubus":
            return self._send(404, "{}")
        allowed = MODE == "vuln" and config in ("wificfg", "system", "auto_update")
        missing = 0 if os.environ.get("NETCORE_RPCD") == "old" else 4
        result = missing if allowed or MODE == "other" else 6
        self._send(200, json.dumps({"jsonrpc": "2.0", "id": ident, "result": [result]}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
