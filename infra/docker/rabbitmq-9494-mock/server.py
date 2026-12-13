#!/usr/bin/env python3
"""RabbitMQ management API mock — loopback_users bypass via X-Forwarded-For (CVE-2014-9494).

Environment:
  RABBITMQ_MODE   vuln | patched (default)
                    vuln:    guest from a "remote" address is refused unless
                             the request carries X-Forwarded-For: 127.0.0.1
                    patched: guest is always refused (localhost only)
  RABBITMQ_PAGE   default | catchall | open
                    catchall: /api/whoami always answers the guest record
                    open:     guest is allowed from anywhere (no loopback_users)
                    (both must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RABBITMQ_MODE", "patched")
PAGE = os.environ.get("RABBITMQ_PAGE", "default")

GUEST_AUTH = "Basic Z3Vlc3Q6Z3Vlc3Q="
WHOAMI = '{"name":"guest","tags":"administrator","auth_backend":"rabbit_auth_backend_internal"}'
REFUSED = '{"error":"not_authorised","reason":"User can only log in via localhost"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] != "/api/whoami":
            self._send(404, '{"error":"Object Not Found"}')
        elif PAGE in ("catchall", "open"):
            self._send(200, WHOAMI)
        elif self.headers.get("Authorization") != GUEST_AUTH:
            self._send(401, '{"error":"not_authorised","reason":"Not management user"}')
        elif MODE == "vuln" and self.headers.get("X-Forwarded-For") == "127.0.0.1":
            self._send(200, WHOAMI)
        else:
            self._send(401, REFUSED)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
