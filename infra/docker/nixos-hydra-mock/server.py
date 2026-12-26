#!/usr/bin/env python3
"""NixOS Hydra mock. HYDRA_MODE: vuln, patched (backport: same release date), newer."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HYDRA_MODE", "patched")
RELEASE = "2024-10-01" if MODE == "newer" else "2024-03-08"
HOME = ('<!DOCTYPE html>\n<html><head><title>Hydra - Overview</title></head><body>\n'
        '<em><a href="http://nixos.org/hydra" target="_blank" class="squiggle">Hydra</a> '
        '%s (using nix-2.20.8).</em>\n</body></html>\n' % RELEASE)
EMPTY = '{"jobsetsTriggered":[]}'
REFUSED = ('{"error":"Caught exception in Hydra::Controller::API->push \\"Can\'t call method '
           '\\"project\\" on an undefined value\\"","jobsetsTriggered":[]}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, HOME, "text/html; charset=UTF-8")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        origin = self.headers.get("Origin", "")
        if origin.split("://")[-1] != self.headers.get("Host", ""):
            return self._send(403, '{"error":"POST requests should come from the base URL."}',
                              "application/json")
        if not self.path.startswith("/api/push?jobsets="):
            return self._send(404, "Not found", "text/plain")
        self._send(200, REFUSED if MODE == "patched" else EMPTY, "application/json; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
