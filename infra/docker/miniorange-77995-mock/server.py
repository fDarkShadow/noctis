#!/usr/bin/env python3
"""miniOrange OAuth client manifest mock for CVE-2026-77995.

MINIORANGE_MODE: vuln (3.1.9), patched (3.2.0), other (a different component under the same path).
MINIORANGE_VERSION: announce this release instead (e.g. 1.2.5, a fixed release of another edition)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MINIORANGE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        if urlsplit(self.path).path != "/administrator/components/com_miniorange_oauth/miniorange_oauth.xml":
            return self._send(404, "Not found", "text/plain")
        name = "com_other" if MODE == "other" else "COM_MINIORANGE_OAUTH"
        version = os.environ.get("MINIORANGE_VERSION") or ("3.2.0" if MODE == "patched" else "3.1.9")
        self._send(200, '<?xml version="1.0" encoding="utf-8"?>\n<extension type="component" version="3.0">\n'
                        f"\t<name>{name}</name>\n\t<version>{version}</version>\n</extension>\n",
                   "application/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
