#!/usr/bin/env python3
"""free5GC PCF mock (CVE-2026-42083): the authorization check of the AM and SM policy control routes.

PCF_MODE: vuln (SM policy routes without the check) | patched | oauth_off (NRF does not require OAuth2).
Replies copied from the free5gc/pcf v4.2.1 and v4.2.2 images.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PCF_MODE", "patched")
UNAUTHORIZED = '{"error":"verify OAuth Authorization header invalid"}'
ROUTES = {
    "/npcf-am-policy-control/v1/policies/": "polAssoId not found  in PCF",
    "/npcf-smpolicycontrol/v1/sm-policies/": "smPolicyID not found in PCF",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        for prefix, detail in ROUTES.items():
            if self.path.startswith(prefix):
                unchecked = MODE == "oauth_off" or (MODE == "vuln" and "smpolicy" in prefix)
                if unchecked or "Authorization" in self.headers:
                    self._send(404, '{"status":404,"detail":"%s","cause":"CONTEXT_NOT_FOUND"}' % detail)
                else:
                    self._send(401, UNAUTHORIZED)
                return
        self._send(404, "404 page not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
