#!/usr/bin/env python3
"""pyLoad web UI mock: serves the interactive-captcha userscript without a login (CVE-2025-53890)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("PYLOAD_MODE", "patched") == "vuln"
OTHER = os.environ.get("OTHER", "") == "1"

HEADER = """// ==UserScript==
// @name         pyLoad Script for Interactive Captcha
// @namespace    https://pyload.net/
// @version      %s
// ==/UserScript==
"""
VULN = HEADER % "0.19" + "try {\n    eval(request.params.script.code);\n} catch(err) {}\n"
FIXED = HEADER % "0.20" + (
    "let scriptFunction = new Function('request', 'gpyload', '\"use strict\";' + request.params.script.code);\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/static/js/captcha-interactive.user.js":
            self._send(404, "Not found")
        elif OTHER:
            # another app's script that also uses eval()
            self._send(200, "eval(request.params.script.code);\n", "application/javascript")
        else:
            self._send(200, VULN if VULN_MODE else FIXED, "application/javascript")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
