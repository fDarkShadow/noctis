#!/usr/bin/env python3
"""CasaOS mock (CVE-2025-34171)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: 0.4.15 debug report without token - patched: a release asking for a token - other: catch-all site
MODE = os.environ.get("CASAOS_MODE", "patched")
DEBUG = json.dumps({"success": 200, "message": "ok", "data":
                    "\n\t - OS: linux\n\t - CasaOS Version: 0.4.15\n\t - Disk Total: 258019 \n"
                    "\t - Disk Used: 10604 \n\t - System Info: [Debian GNU/Linux 12]\n"}, separators=(",", ":"))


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
        if MODE == "other":
            return self._send(200, "<html><title>Home</title>CasaOS Version: 0.4.15</html>", "text/html")
        if self.path != "/v1/sys/debug":
            return self._send(404, '{"message":"Not Found"}')
        if MODE == "vuln":
            return self._send(200, DEBUG)
        self._send(401, '{"success":401,"message":"token error"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
