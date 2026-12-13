#!/usr/bin/env python3
"""Loxone Miniserver mock — default admin login over the /ws WebSocket handshake.

GET /jdev/sys/getkey -> {"LL": { "control": "dev/sys/getkey", "value": "<hex>", "Code": "200"}}
GET /ws (Upgrade)    -> 101 when Sec-WebSocket-Protocol == HMAC-SHA1(key, "admin:admin") (hex)

LOXONE_MODE
  vuln     admin:admin is accepted
  patched  the admin password was changed: the handshake is refused (403)
  blanket  honeypot: every handshake is switched, whatever the hash
"""
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LOXONE_MODE", "patched")
KEY = "A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4"
GOOD = hmac.new(bytes.fromhex(KEY), b"admin:admin", hashlib.sha1).hexdigest()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        if self.path.startswith("/jdev/sys/getkey"):
            return self._send(200, '{"LL": { "control": "dev/sys/getkey", "value": "%s", "Code": "200"}}' % KEY)
        if self.path == "/ws":
            proto = self.headers.get("Sec-WebSocket-Protocol", "")
            if MODE == "blanket" or (MODE == "vuln" and proto.lower() == GOOD):
                self.send_response(101, "Switching Protocols")
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.send_header("Sec-WebSocket-Protocol", proto)
                self.end_headers()
                self.close_connection = True
                return
            return self._send(403, "Forbidden", "text/plain")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
