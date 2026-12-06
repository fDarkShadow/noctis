#!/usr/bin/env python3
"""Lucent VitalSuite mock — VsSetCookie.exe authentication bypass (CVE-2002-0236).

VITALSUITE_MODE:
  vuln       /cgi-bin/VsSetCookie.exe is installed. Without a known user it
             answers HTTP 200 with a login-style page and no cookie; with
             ?vsuser=<a known account> (VITALSUITE_USERS, comma-separated,
             default "netadmin") it answers 200 with a Set-Cookie session for
             that user — no password asked. Any other name in /cgi-bin is 404.
  anycookie  VsSetCookie.exe sets a cookie for every request, whatever the
             user name — the feed must stay at the presence level.
  download   /cgi-bin/VsSetCookie.exe is only served as a file (no execute
             permission): HTTP 200, application/octet-stream, "MZ" body.
  catchall   the program is not installed, but every path answers HTTP 200
             with a page echoing the URL (soft-404).
  patched    program removed: plain 404 everywhere.
"""
import os
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("VITALSUITE_MODE", "patched")
USERS = {u.strip() for u in os.environ.get("VITALSUITE_USERS", "netadmin").split(",") if u.strip()}
PROGRAM = "/cgi-bin/VsSetCookie.exe"

LOGIN = (
    "<HTML><HEAD><TITLE>VitalSuite</TITLE></HEAD>\n"
    "<BODY BGCOLOR=\"#FFFFFF\">\n"
    "<H2>Lucent VitalSuite</H2>\n"
    "<P>Please log in to access VitalNet.</P>\n"
    "</BODY></HTML>\n"
)

WELCOME = (
    "<HTML><HEAD><TITLE>VitalSuite</TITLE>"
    "<META HTTP-EQUIV=\"Refresh\" CONTENT=\"0; URL=/vitalnet/index.html\"></HEAD>\n"
    "<BODY>Welcome %s</BODY></HTML>\n"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/5.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", cookie=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        user = (parse_qs(query).get("vsuser") or [""])[0]
        if MODE in ("vuln", "anycookie") and path == PROGRAM:
            if user and (MODE == "anycookie" or user in USERS):
                cookie = "VsUser=%s; VsSession=%s; path=/" % (user, uuid.uuid4().hex)
                self._send(200, WELCOME % user, cookie=cookie)
            elif MODE == "anycookie":
                self._send(200, LOGIN, cookie="VsSession=%s; path=/" % uuid.uuid4().hex)
            else:
                self._send(200, LOGIN)
        elif MODE == "download" and path == PROGRAM:
            self._send(200, b"MZ\x90\x00\x03\x00\x00\x00\x04\x00" + b"\x00" * 54,
                       ct="application/octet-stream")
        elif MODE == "catchall":
            self._send(200, "<HTML><BODY>Page %s</BODY></HTML>\n" % path)
        else:
            self._send(404, "<html><body><h2>HTTP 404 - File not found</h2></body></html>\n")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
