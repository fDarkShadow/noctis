#!/usr/bin/env python3
"""Scoold API authentication mock (CVE-2024-50334).

SCOOLD_MODE:
  vuln      /api;/config/options skips authentication (1.63.0)
  patched   both forms answer 401 (1.64.0)
  catchall  every path answers 200 with the settings table
  other     another product: /api paths answer 404
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SCOOLD_MODE", "patched")
TABLE = ("\n## Core\n\n| Property key & Description | Default Value | Type |\n|  ---  | ---  | ---  |\n"
         "|`scoold.para_secret_key`<br>Secret key of the Para app used by Scoold. | `x` | `String`|\n"
         "|`scoold.app_secret_key`<br>A random secret string, min. 32 chars long. | `` | `String`|\n")
DENIED = '{\n  "error" : "Unauthenticated request! 401 Unauthorized"\n}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        raw = self.path.split("?")[0]
        clean = "/".join(part.split(";")[0] for part in raw.split("/"))
        if MODE == "catchall":
            return self._send(200, TABLE, "text/markdown")
        if MODE == "other" or clean != "/api/config/options":
            return self._send(404, "Not found", "text/plain")
        # 1.63.0 recognises an API request from the raw URI only.
        if MODE == "vuln" and not raw.startswith("/api/"):
            return self._send(200, TABLE, "text/markdown;charset=UTF-8")
        return self._send(401, DENIED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
