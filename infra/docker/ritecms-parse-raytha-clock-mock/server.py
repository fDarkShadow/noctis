#!/usr/bin/env python3
"""Mock for RiteCMS, Parse Server pages, All in One Time Clock Lite and Raytha.
MOCK_MODE: vuln | patched | echo (another product that repeats whatever it receives)."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _value(self, v):
        return v if MODE == "vuln" else html.escape(v)

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if MODE == "echo":
            self._send(200, "<html><body>" + unquote(self.path) + "</body></html>")
        elif u.path == "/index.php" and "qs" in q:
            self._send(404, '<html><head><meta name="generator" content="RiteCMS 3.1" /></head><body>'
                       '<form action="http://localhost/%s" method="post"></form></body></html>'
                       % self._value(q["qs"].lower()))
        elif u.path == "/parse/apps/password_reset.html":
            loc = q.get("locale", "")
            self._send(200, '<html><body><input name="locale" type="hidden" id="locale" value="%s" /></body></html>'
                       % self._value(loc), headers=[("x-parse-page-param-locale", loc)])
        elif u.path == "/account/login":
            self._send(200, '<html><body><form action="/account/login?returnUrl=%s" method="post">'
                       '<input name="__RequestVerificationToken" type="hidden" value="x" /></form>'
                       'Raytha CMS</body></html>' % self._value(q.get("returnUrl", "")))
        elif u.path == "/healthz":
            self._send(200, json.dumps({"version": "1.4.5" if MODE == "vuln" else "1.4.6", "status": "Healthy",
                                        "checks": [{"name": "postgres", "status": "Healthy"}]}, indent=2),
                       "application/json")
        elif u.path == "/raytha/login":
            self._send(200, '<html><head><link href="/raytha_admin/css/site.css" rel="stylesheet" /></head></html>')
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        f = {k: v[0] for k, v in parse_qs(data).items()}
        if MODE == "echo":
            self._send(200, json.dumps(f))
        elif self.path == "/wp-admin/admin-ajax.php" and f.get("action") == "aio_time_clock_lite_js":
            nonce = f.get("nonce", "")
            if MODE != "vuln":
                nonce = html.escape(nonce)
            self._send(200, json.dumps({"response": "failed", "message": "Not authorized to perform this action",
                                        "nonce": nonce, "clock_action": f.get("clock_action", "")},
                                       separators=(",", ":")))
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
