#!/usr/bin/env python3
"""1Panel public login settings (CVE-2025-66507), bodies copied from v2.0.13 and v2.0.14.

ONEPANEL_MODE: vuln (no needCaptcha) or patched. ONEPANEL_VARIANT=other: another application on the same path; old: the 2.0.0 shape.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("ONEPANEL_MODE", "patched") == "vuln"
VARIANT = os.environ.get("ONEPANEL_VARIANT", "")
BASE = ('"isDemo":false,"isIntl":false,"isOffLine":false,"isFxplay":false,"language":"en",'
        '"menuTabs":"Disable","panelName":"1Panel","theme":"light"')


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
        if VARIANT == "other":
            self._send(200, '{"code":200,"message":"","data":{"panelName":"Admin","theme":"light"}}')
        elif self.path == "/api/v2/core/auth/setting" and VARIANT == "old":
            # 2.0.0 / 2.0.1: the whole settings object, no isIntl.
            self._send(200, '{"code":200,"message":"","data":{"panelName":"1Panel","theme":"light",'
                            '"menuTabs":"Disable","language":"en","securityEntrance":"","mfaStatus":"Disable"}}')
        elif self.path == "/api/v2/core/auth/setting":
            extra = "" if VULN else ',"needCaptcha":false'
            self._send(200, '{"code":200,"message":"","data":{' + BASE + extra + "}}")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
