#!/usr/bin/env python3
"""HPE Networking Fabric Composer GET /api/versions (CVE-2026-95750).

MODE: vuln | patched. VARIANT: "" | 73 (7.3 branch) | 733 (7.3.3 / 7.3.4) | other
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("AFC_MODE", "patched") == "vuln"
VARIANT = os.environ.get("AFC_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/api/versions":
            return self._send(404, "Not found")
        if VARIANT == "73":
            ver = "7.3.4-13000" if VULN else "7.3.5-13100"
        elif VARIANT == "733":
            ver = "7.3.3-12000" if VULN else "7.3.4-13000"
        else:
            ver = "7.4.0-14000" if VULN else "7.4.1-14100"
        if VARIANT == "other":
            return self._send(200, '{"result":{"software":"7.0.0-1"}}', "application/json")
        self._send(200, '{"count":1,"result":{"supported":["1.0"],"software":"%s","release":true,'
                        '"qualified_cx_api_versions":["10.09","10.10"]},"time":"1mS"}' % ver, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
