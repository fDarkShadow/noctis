#!/usr/bin/env python3
"""Advantech WebAccess 8.1 WaExlViewer mock — CVE-2017-5152.

GET /WaExlViewer/templateList.aspx: without a session flag -> 302 to signinonly.asp,
with it -> the "Template List" page.
POST /WaExlViewer/openRpt.aspx: vuln sets the session flag (no auth check); patched
requires an authenticated session and ignores the anonymous POST.

ADVANTECH5152_MODE: vuln | patched | public (template list served to everyone,
no redirect -> must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ADVANTECH5152_MODE", "patched")
SESSIONS = set()

LIST = ("<html><body><h1>Template List</h1><script>function popupChangeTemplateDiv(){}"
        "</script><input name=\"templateName\"></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "ASP.NET_SessionId":
                return v
        return ""

    def do_GET(self):
        path = self.path.split("?")[0]
        if path != "/WaExlViewer/templateList.aspx":
            return self._send(404, "Not found")
        if MODE == "public" or self._sid() in SESSIONS:
            return self._send(200, LIST)
        self._send(302, '<html><body>Object moved to <a href="/signinonly.asp">here</a></body></html>',
                   extra={"Location": "/signinonly.asp"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        self.rfile.read(n)
        if self.path.split("?")[0] != "/WaExlViewer/openRpt.aspx":
            return self._send(404, "Not found")
        if MODE == "vuln" and self._sid():
            SESSIONS.add(self._sid())
        self._send(200, "<html><body>ok</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
