#!/usr/bin/env python3
"""Soumettre.fr WordPress plugin mock (CVE-2025-4654).

SOUMETTRE_MODE
  vuln       2.1.5, site not connected: md5("--<time>") is accepted
  patched    2.1.6: every unsigned request is refused
  connected  2.1.5 with an API key and secret
  catchall   every request gets the success JSON (control must suppress it)
  other      no Soumettre route
"""
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SOUMETTRE_MODE", "patched")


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
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if MODE == "catchall":
            return self._send(200, '{"version":"2.1.5","status":"ok"}')
        if MODE == "other" or url.path != "/" or route != "/soumettre/v2/version":
            return self._send(404, '{"code":"rest_no_route"}')
        signature = query.get("signature", [""])[0]
        empty = hashlib.md5(("--" + query.get("time", [""])[0]).encode()).hexdigest()
        # patched: 2.1.6; connected: 2.1.5 with an API key set
        if MODE == "vuln" and signature == empty:
            return self._send(200, '{"version":"2.1.5","status":"ok"}')
        self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
