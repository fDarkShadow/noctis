#!/usr/bin/env python3
# Mock for the lot 570 feeds. LOT570_APP picks the product, LOT570_MODE vuln|patched.
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

APP = os.environ.get("LOT570_APP", "other")
VULN = os.environ.get("LOT570_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if not isinstance(body, str):
            # pretty-printed, as Flask does in debug mode (the upstream run.py)
            body, ct = json.dumps(body, indent=2), "application/json"
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if APP == "zitadel" and self.path == "/ui/v2/login/loginname":
            build = "EDkmlTVnQl1cbPNvr0fO3" if VULN else "mgkK8O4Cd3tVOsha6kvhd"
            return self._send(200, '<html><script src="/ui/v2/login/_next/static/chunks/main.js"></script>'
                              '<script>self.__next_f.push([1,"0:{\\"b\\":\\"' + build + '\\"}"])</script></html>')
        if APP == "meeple" and self.path == "/players":
            if not VULN:
                return self._send(401, {"msg": "Missing cookie \"jwt_token\""})
            return self._send(200, [{"_id": "6b2c0723d3ce823765a78101", "username": "alice",
                                     "password": "scrypt:32768:8:1$abc$0123", "longest_winstreak": 0,
                                     "num_competitive_win": 0}])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
