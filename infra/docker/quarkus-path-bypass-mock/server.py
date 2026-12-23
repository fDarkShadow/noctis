#!/usr/bin/env python3
"""Quarkus HTTP permission bypass (CVE-2026-87743), modelled on real 3.27.5.2 / 3.27.5.3 replies.

/admin/* is protected. QUARKUS_MODE:
  vuln     /admin/..%3b/x passes the permission check and is routed under /admin
  patched  every /admin request is refused
  other    a non-Quarkus server with the same split (no Vert.x 404 page): must stay clean
  authall  Quarkus refusing every path
  routed   patched Quarkus protecting only the /admin/{id} route (annotation): deeper paths are not found
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("QUARKUS_MODE", "patched")
NOT_FOUND = "<html><body><h1>Resource not found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        data = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "authall":
            return self._send(401, "", [("www-authenticate", "basic")])
        if MODE == "routed" and path.startswith("/admin/") and path.count("/") > 2:
            return self._send(404, NOT_FOUND)
        if path.startswith("/admin/"):
            if MODE in ("vuln", "other") and path.startswith("/admin/..%3b/"):
                return self._send(200, "SECRET")
            return self._send(401, "", [("www-authenticate", "basic")])
        if MODE == "other":
            return self._send(404, "Not found")
        return self._send(404, NOT_FOUND)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
