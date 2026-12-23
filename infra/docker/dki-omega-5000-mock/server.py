#!/usr/bin/env python3
"""Omega 5000 API. OMEGA_MODE: vuln | patched | open | catchall | errormsg | other"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OMEGA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        data = '{"records":[{"id":"1","site_name":"Demo Terminal","banner":"Unauthorized access is prohibited"}]}'
        deny = '{"message":"Access denied. Invalid token."}'
        if MODE == "other":
            return self._send(404, "Not found")
        if MODE == "catchall":
            if "User-Agent" in self.headers:
                return self._send(401, deny, "application/json")
            return self._send(200, data, "application/json")
        if MODE == "errormsg":
            if "User-Agent" in self.headers:
                return self._send(401, deny, "application/json")
            return self._send(200, '{"message":"Authentication failed."}', "application/json")
        if self.path != "/api/pages/site_config/read.php":
            return self._send(404, "Not found")
        bypass = "User-Agent" not in self.headers and MODE == "vuln"
        if MODE == "open" or bypass:
            return self._send(200, data, "application/json")
        self._send(401, deny, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
