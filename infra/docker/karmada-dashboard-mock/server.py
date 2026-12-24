#!/usr/bin/env python3
"""Karmada Dashboard mock for CVE-2025-62714: API without authentication."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("KARMADA_MODE", "patched") == "vuln"
MODE = os.environ.get("MODE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ctype="application/json", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] != "/api/v1/namespace":
            self._send(404, "404 page not found", "text/plain")
        elif MODE == "other":
            self._send(200, '{"listMeta":{"totalItems":1},"namespaces":[{"objectMeta":{"name":"default"},"phase":"Active"}]}')
        elif VULN:
            self._send(200, '{"code":200,"message":"success","data":{"listMeta":{"totalItems":1},"namespaces":['
                            '{"objectMeta":{"name":"default"},"typeMeta":{"kind":"namespace"},"phase":"Active",'
                            '"skipAutoPropagation":false}]}}')
        else:
            self._send(401, '{"code":401,"message":"Forbidden","data":null}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
