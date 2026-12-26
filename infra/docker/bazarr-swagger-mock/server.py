#!/usr/bin/env python3
"""Bazarr /api/swaggerui/static file read (CVE-2024-40348) mock.
BAZARR_MODE: vuln | patched | basic (vulnerable, Basic auth on the pages) |
windows (vulnerable, win.ini) | other (unrelated site answering 200) |
everywhere (Bazarr front, but every other path returns passwd — a catch-all server)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("BAZARR_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nbin:x:1:1:bin:/bin:/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
INDEX = "<!doctype html>\n<html><head>\n<title>Bazarr</title>\n</head><body></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path.split("?", 1)[0])
        if MODE == "other":
            return self._send(200, "<html><title>Welcome</title></html>", "text/html")
        if path == "/":
            if MODE == "basic":
                return self._send(401, "Unauthorized",
                                  extra=[("WWW-Authenticate", 'Basic realm="Login Required"')])
            return self._send(200, INDEX, "text/html; charset=utf-8")
        if MODE == "everywhere":
            return self._send(200, PASSWD)
        if path.startswith("/api/swaggerui/static/") and "/../" in path:
            if MODE == "patched":
                return self._send(404, "")
            if MODE == "windows" and path.endswith("/windows/win.ini"):
                return self._send(200, WIN_INI, "application/octet-stream")
            if MODE != "windows" and path.endswith("/etc/passwd"):
                return self._send(200, PASSWD, "application/octet-stream")
            return self._send(500, "Internal Server Error")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
