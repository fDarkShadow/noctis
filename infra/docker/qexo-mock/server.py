#!/usr/bin/env python3
"""Qexo mock (CVE-2026-44828).

QEXO_MODE     "vuln": the setup API processes anonymous requests (4.0.x / 4.1.x); "patched" (default): refuses with 403 (4.2.0)
QEXO_VARIANT  "setup": instance not installed yet (/login/ redirects to /init/); "other": another Django application with the same API path
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

VULN = os.environ.get("QEXO_MODE", "patched") == "vuln"
VARIANT = os.environ.get("QEXO_VARIANT", "")
TOKEN = "a1B2c3D4e5F6g7H8a1B2c3D4e5F6g7H8"
NAME = "Inventory" if VARIANT == "other" else "Qexo"
ASSET = "/static/app" if VARIANT == "other" else "https://unpkg.com/qexo-static@4.0.1/qexo"
LOGIN = ('<!DOCTYPE html><html><head><title>%s</title><link href="%s/argon/argon-dashboard.css" rel="stylesheet">'
         '</head><body><form method="post"><input name="username"><input name="password" type="password"></form></body></html>') % (NAME, ASSET)


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/login/":
            return self._send(404, "Not found", "text/plain")
        if VARIANT == "setup":
            return self._send(302, "", "text/html", [("Location", "/init/")])
        self._send(200, LOGIN, "text/html; charset=utf-8",
                   [("Set-Cookie", "csrftoken=%s; expires=Tue, 01 Jan 2030 00:00:00 GMT; Max-Age=31449600; Path=/; SameSite=Lax" % TOKEN)])

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        if self.path != "/api/init_step/":
            return self._send(404, "Not found", "text/plain")
        # Django CSRF: cookie and header token must match, and the Origin must be the requested host
        origin = self.headers.get("Origin", "")
        if (self.headers.get("X-CSRFToken") != TOKEN or ("csrftoken=" + TOKEN) not in self.headers.get("Cookie", "")
                or origin.split("://")[-1] != self.headers.get("Host", "")):
            return self._send(403, "<h1>Forbidden</h1><p>CSRF verification failed.</p>", "text/html")
        # a request carrying a step would reset the setup state: the test must never send one
        if "step=" in body:
            return self._send(500, "step must never be sent", "text/plain")
        if not VULN:
            return self._send(403, '{"msg": "\\u521d\\u59cb\\u5316\\u5df2\\u5b8c\\u6210", "status": false}')
        self._send(200, '{"msg": "\\u64cd\\u4f5c\\u5931\\u8d25!", "status": false, "current_step": null, "context": {}}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
