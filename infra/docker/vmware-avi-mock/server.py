#!/usr/bin/env python3
"""Avi Controller initial-data mock (CVE-2025-22217).

vuln announces 30.2.2, patched 31.1.1. LOT_VARIANT: old (30.1.1), patchtag (30.2.2 with its 2p2 patch
announced), branch22 (22.1.7, not affected), other (a version object without the controller's sign-in state)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")


def route(path, query):
    if path != "/api/initial-data":
        return 404, "Not found", "text/html"
    ver, tag = ("30.2.2", "30.2.2") if VULN else ("31.1.1", "31.1.1")
    if VARIANT == "old":
        ver = tag = "30.1.1"
    elif VARIANT == "patchtag":
        ver, tag = "30.2.2", "30.2.2-2p2"
    elif VARIANT == "branch22":
        ver = tag = "22.1.7"
    version = '"version":{"build":9000,"Version":"%s","Tag":"%s","Product":"controller"}' % (ver, tag)
    if VARIANT == "other":
        return 200, '{"version":{"Version":"30.2.2"}}', "application/json"
    return 200, '{%s,"sso":false,"sso_logged_in":false,"user_initial_setup":true}' % version, "application/json"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        code, body, ct = route(url.path, {k: v[0] for k, v in parse_qs(url.query).items()})
        self._send(code, body, ct)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
