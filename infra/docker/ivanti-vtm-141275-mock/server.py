#!/usr/bin/env python3
"""Ivanti vTM admin login (CVE-2026-141275), modelled on the pulsesecure/vtm
22.9r6 (vuln) and 22.9r7 (patched) images. VTM_MODE=other is another product."""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("VTM_MODE", "patched")
RELEASE = "22.9r6" if MODE == "vuln" else "22.9r7"
TITLE = "Other appliance" if MODE == "other" else "Login (Virtual Traffic Manager: Community Edition :: mock)"
LOGIN = ("""<!DOCTYPE html><html lang="en"><head><title>%s</title>
<link rel="shortcut icon" href="/apps/zxtm-%s/lang/en_us/images/favicon.ico" type="image/x-icon"/>
<link rel="stylesheet" href="/apps/zxtm-%s/lang/en_us/login.css" type="text/css"/></head>
<body></body></html>""" % (TITLE, RELEASE, RELEASE)).encode()
COOKIE = "ZeusTMZAUTH_B2A9A89AC7E03F019CFA226E02EB34D6"
SESSIONS = set()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", headers=()):
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/apps/zxtm/login.cgi":
            return self._send(200, LOGIN)
        if self.path == "/apps/zxtm/index.fcgi?section=Logout":
            for sid in list(SESSIONS):
                if "%s=%s" % (COOKIE, sid) in self.headers.get("Cookie", ""):
                    SESSIONS.discard(sid)
            return self._send(302, headers=[("Location", "/apps/zxtm/?section=Logout")])
        self._send(404, b"Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1"))
        if self.path != "/apps/zxtm/login.cgi":
            return self._send(404, b"Not found")
        try:
            xml = base64.b64decode(form["SAMLResponse"][0]).decode()
        except (KeyError, ValueError):
            xml = ""
        if MODE != "vuln" or not re.search(r"<saml:NameID>[^<]+</saml:NameID>", xml):
            return self._send(200, LOGIN)
        sid = os.urandom(16).hex().upper() + "%3A1"
        SESSIONS.add(sid)
        self._send(302, headers=[
            ("Set-Cookie", "%s=%s; Path=/; Secure; HttpOnly" % (COOKIE, sid)),
            ("Set-Cookie", "%sTIME=1; Path=/; Secure" % COOKIE),
            ("Location", "/apps/zxtm/")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
