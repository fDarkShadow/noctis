#!/usr/bin/env python3
"""Generic "version announced on an HTTP page" mock (no CVE).

Serves one configurable page, so a remote-banner feed that does a single GET and parses the
version out of the reply can be exercised with any announced version (vuln / boundary / patched
/ other product) without a dedicated mock per product.

HVP_PATH    page path (default /status.php); only an exact match of HVP_PREFIX + HVP_PATH is served
HVP_PREFIX  optional directory the application lives under (default "", e.g. /owncloud)
HVP_BODY    the reply body, verbatim
HVP_CT      Content-Type (default application/json)
HVP_STATUS  status code (default 200)
HVP_SERVER  optional Server response header value (replaces the default one)
HVP_SERVER_COOKIE "1" sends HVP_SERVER only to a request with a sid cookie, else a bare "MiniServ" (Webmin 2.100+);
                  any other value names the cookie (Usermin 2.000+ uses "usid")
HVP_PATH2   optional second page (HVP_BODY2 / HVP_CT2, default text/plain), served under the same HVP_PREFIX
HVP_CATCHALL "1" answers every path like HVP_PATH (a catch-all server)
HVP_HEADERS optional extra response headers, "Name: value" lines separated by "|"
Every other path answers 404 with a short page that names no product.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PATH = os.environ.get("HVP_PATH", "/status.php")
PREFIX = os.environ.get("HVP_PREFIX", "")
BODY = os.environ.get("HVP_BODY", "")
CT = os.environ.get("HVP_CT", "application/json")
STATUS = int(os.environ.get("HVP_STATUS", "200"))
SERVER = os.environ.get("HVP_SERVER", "")
PATH2 = os.environ.get("HVP_PATH2", "")
CATCHALL = os.environ.get("HVP_CATCHALL", "") == "1"
SERVER_COOKIE = os.environ.get("HVP_SERVER_COOKIE", "")
if SERVER_COOKIE == "1":
    SERVER_COOKIE = "sid"
BODY2 = os.environ.get("HVP_BODY2", "")
CT2 = os.environ.get("HVP_CT2", "text/plain")
HEADERS = [h.split(":", 1) for h in os.environ.get("HVP_HEADERS", "").split("|") if ":" in h]


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        headers = getattr(self, "headers", None)
        if SERVER_COOKIE and not re.search(rf"(^|[\s;]){re.escape(SERVER_COOKIE)}=[a-f0-9]+", (headers and headers.get("Cookie")) or ""):
            return "MiniServ"
        return SERVER or super().version_string()

    def _send(self, code, body, ct):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        if code == STATUS:
            for k, v in HEADERS:
                self.send_header(k.strip(), v.strip())
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        # Real phpMyFAQ 3.1+ answers 500 to a request without a User-Agent.
        if "phpMyFAQ" in BODY and self.headers.get("User-Agent") is None:
            return self._send(500, "Internal Server Error", "text/plain")
        if CATCHALL or self.path.split("?", 1)[0] == PREFIX + PATH:
            self._send(STATUS, BODY, CT)
        elif PATH2 and self.path.split("?", 1)[0] == PREFIX + PATH2:
            self._send(200, BODY2, CT2)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()

    def do_PUT(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
