#!/usr/bin/env python3
"""ZEN Load Balancer /config/global.conf mock (no CVE).

ZEN_MODE
  vuln      /config/global.conf returns the global configuration without login
  patched   /config/ answers 401
  catchall  every path returns the configuration text (the control path must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ZEN_MODE", "patched")
CONF = (
    "#Zen Load Balancer global config\n$configdir=\"/usr/local/zenloadbalancer/config\";\n"
    "$logdir=\"/var/log\";\n$basedir=\"/usr/local/zenloadbalancer\";\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.partition("?")[0]
        if MODE == "catchall":
            self._send(200, CONF)
        elif path == "/config/global.conf":
            if MODE == "vuln":
                self._send(200, CONF)
            else:
                self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="Zen"')])
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
