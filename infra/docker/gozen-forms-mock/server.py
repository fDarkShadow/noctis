#!/usr/bin/env python3
"""WordPress GoZen Forms 1.1.5 (CVE-2025-6782, -6783): readme.md and the two REST routes, answers as observed on the
real plugin. Nothing is stored.

GOZEN_MODE: vuln (quotes break the query) or patched (forms-id escaped). GOZEN_VARIANT: "old" (1.0.12, no probe
expected), "blocked" (readme of 1.1.5 but the routes answer 403: version finding only) or "other" (another plugin).
"""
import json
from urllib.parse import parse_qs, urlsplit

import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("GOZEN_MODE", "patched") == "vuln"
VARIANT = os.environ.get("GOZEN_VARIANT", "")
VERSION = "1.0.12" if VARIANT == "old" else "1.1.5"
# The advisory lists no fixed release: the patched image stands for a later, escaped build.
if not VULN:
    VERSION = "1.1.6"
NAME = "Other Forms" if VARIANT == "other" else "GoZen Forms"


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
        if self.path == "/wp-content/plugins/gozen-forms/readme.md":
            self._send(200, f"=== {NAME} ===\nContributors: OptinlyHQ\nStable tag: {VERSION}\n", "text/markdown")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        route = (parse_qs(urlsplit(self.path).query).get("rest_route") or [""])[0]
        forms_id = self.headers.get("forms-id") or ""
        if VARIANT == "blocked":
            self._send(403, "Forbidden", "text/plain")
        elif route == "/gozen-forms/v1/activecode":
            broken = VULN and forms_id.count("'") % 2 == 1
            self._reply("PROCESSED", False if broken else 0)
        elif route == "/gozen-forms/v1/embedsc":
            if VULN and "' UNION SELECT 1,2,3,4,5,6,7-- " in forms_id:
                self._reply("UPdATE form", 0)
            else:
                self._reply("PROCESSED", False)
        else:
            self._send(404, "Not found", "text/plain")

    def _reply(self, code, data):
        self._send(200, json.dumps({"success": True, "RESPONSE_CODE": code, "data": data}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
