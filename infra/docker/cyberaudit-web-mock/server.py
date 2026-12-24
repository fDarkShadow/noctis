#!/usr/bin/env python3
"""CyberAudit-Web stand-in for CVE-2025-22375 (request sequence of the DIVD disclosure).

CAW_MODE: vuln | patched | catchall (every path 200) | other (no CyberAudit-Web) |
flaky (manage page unavailable once, then a generic 200 page).
"""
import os
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CAW_MODE", "patched")
MANAGE = set()
LOGIN = '<html><title>CyberAudit-Web</title><form action="/CyberAuditWeb/mobile/Login.do"><input name="userName"></form></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, LOGIN, [("Set-Cookie", "JSESSIONID=0; Path=/")])
        if MODE == "other":
            return self._send(404, "Not found")
        sid = ""
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "JSESSIONID":
                sid = value
        if self.path == "/CyberAuditWeb/mobile/Login.do":
            return self._send(200, LOGIN, [("Set-Cookie", "JSESSIONID=%s; Path=/CyberAuditWeb; HttpOnly" % uuid.uuid4().hex.upper())])
        if self.path == "/CyberAuditWeb/manage/trim/download/3":
            if MODE == "vuln" and sid:
                MANAGE.add(sid)
            return self._send(404, "Please log in")
        if self.path == "/CyberAuditWeb/manage/ManageHome.act":
            if MODE == "flaky":
                if sid not in MANAGE:
                    MANAGE.add(sid)
                    return self._send(503, "Busy")
                return self._send(200, "<html><title>CyberAudit-Web</title><p>Session expired</p></html>")
            if sid in MANAGE:
                return self._send(200, "<html><title>CyberAudit-Web</title><h1>Manage</h1></html>")
            return self._send(302, "", [("Location", "/CyberAuditWeb/Logon.act")])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
