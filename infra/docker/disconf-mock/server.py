#!/usr/bin/env python3
"""disconf-web 2.6.36 configuration routes; patched mode asks for a login on them."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("DISCONF_MODE", "patched") == "vuln"
PREFIX = os.environ.get("DISCONF_PREFIX", "")
# disconf | other (same validator reply, not disconf)
VARIANT = os.environ.get("DISCONF_VARIANT", "disconf")

LOGIN = '{"message":{"global":"\\u8bf7\\u767b\\u5f55\\u7cfb\\u7edf"},"sessionId":"00000000-0000-0000-0000-000000000000","success":"false","status":2006}'
EMPTY_APP = '{"sessionId":"00000000-0000-0000-0000-000000000000","message":{"field":{"app":"app is empty"}},"success":"false","status":2000}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json;charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        routes = {PREFIX + "/api/config/item": '{"status":0,"message":null,"value":""}',
                  PREFIX + "/api/config/simple/list": EMPTY_APP}
        if self.path not in routes:
            return self._send(404, "Not Found", "text/plain")
        if not VULN_MODE:
            return self._send(200, LOGIN)
        if VARIANT == "other" and self.path.endswith("/item"):
            return self._send(200, '{"items":[]}')
        self._send(200, routes[self.path])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
