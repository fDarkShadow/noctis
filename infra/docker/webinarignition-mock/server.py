#!/usr/bin/env python3
"""WebinarIgnition admin-ajax mock (CVE-2025-6441).

WI_MODE: vuln | vuln_fr (French site) | patched | absent (plugin not active) | catchall (same answer to every action).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WI_MODE", "patched")
FORM_ERROR = '{"success":0,"error":1,"message":"Error: Cheating, huh!!!"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        action = parse_qs(self.rfile.read(length).decode(errors="replace")).get("action", [""])[0]
        if self.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif MODE == "catchall":
            self._send(200, FORM_ERROR)
        elif action != "webinarignition_register_support" or MODE == "absent":
            self._send(400, "0")
        elif MODE == "vuln_fr":
            self._send(200, '{"success":0,"error":1,"message":"Erreur\\u00a0: Tricher, hein !!!"}')
        elif MODE == "vuln":
            self._send(200, FORM_ERROR)
        else:
            self._send(403, '{"success":false,"data":{"message":"Invalid security token"}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
