#!/usr/bin/env python3
"""ComfyUI-Manager share_3rdparty routes (CVE-2026-156189).

CMGR_MODE:    vuln (4.4.1) | patched (4.4.2)
CMGR_VARIANT: "" | legacy (3.x paths) | proxy (vulnerable version, route blocked)"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("CMGR_MODE", "patched") == "vuln"
VARIANT = os.environ.get("CMGR_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        legacy = VARIANT == "legacy"
        prefix = "" if legacy else "/v2"
        version = ("V3.31.0" if VULN else "V3.43.2") if legacy else ("V4.4.1" if VULN else "V4.4.2")
        if self.path == prefix + "/manager/version":
            self._send(200, version)
        elif self.path == prefix + "/manager/youml/settings" and VULN and VARIANT != "proxy":
            self._send(404, "")
        else:
            self._send(404, "404: Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
