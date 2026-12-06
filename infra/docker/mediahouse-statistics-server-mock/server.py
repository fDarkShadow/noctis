#!/usr/bin/env python3
"""Mediahouse Statistics Server (LiveStats) mock — CVE-2000-0776 version check.

The real server answers every reply with "Server: Statistics Server <version>"
(the form nmap's service probe reads) and redirects / to its login form, whose
title is "Statistics Server <version>". Releases before 5.03 overflow a buffer
on a GET URL of more than ~2030 bytes; the mock never emulates the overflow
(the feed must not send one) and answers 414 to any URL over 2000 bytes, so a
feed that sent one would be visible in the TP evidence.

Env:
  MH_VERSION        version served (vuln image 5.02, patched image 5.03)
  MH_HEADER_VERSION "1" (default): version in the Server header;
                    "0": header is bare "Statistics Server", version only in
                    the redirect target's <TITLE>
  MH_ABS_LOCATION   "1" (default): absolute Location URL; "0": relative path
  MH_PRODUCT        "mediahouse" (default) or "other": another web server whose
                    page merely mentions "Statistics Server 4.28" (product-gate
                    decoy)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve  # provided by noctis/py-mock-base

VERSION = os.environ.get("MH_VERSION", "5.03")
HDR_VER = os.environ.get("MH_HEADER_VERSION", "1") == "1"
ABS_LOC = os.environ.get("MH_ABS_LOCATION", "1") == "1"
PRODUCT = os.environ.get("MH_PRODUCT", "mediahouse")

LOGIN = """<HTML><HEAD><TITLE>Statistics Server {v}</TITLE></HEAD>
<BODY BGCOLOR="#FFFFFF">
<FORM ACTION="/ss" METHOD="GET"><INPUT TYPE="hidden" NAME="form" VALUE="login">
Server ID: <INPUT TYPE="text" NAME="ID" MAXLENGTH="16"><BR>
Password: <INPUT TYPE="password" NAME="PW"><BR>
<INPUT TYPE="submit" VALUE="Login"></FORM>
<P>Statistics Server &copy; Mediahouse Software Inc.</P>
</BODY></HTML>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def version_string(self):
        if PRODUCT == "other":
            return "Apache/2.4.62 (Unix)"
        return "Statistics Server " + VERSION if HDR_VER else "Statistics Server"

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if len(self.path) > 2000:
            return self._send(414, "URL too long", "text/plain")
        path = self.path.split("?", 1)[0]
        if PRODUCT == "other":
            if path == "/":
                return self._send(200, "<html><head><title>Web stats</title></head><body>"
                                  "We moved off Statistics Server 4.28 last year.</body></html>")
            return self._send(404, "Not found", "text/plain")
        if path == "/":
            host = self.headers.get("Host", "localhost")
            scheme = "https" if getattr(self.server, "is_https", False) or self.connection.__class__.__name__ == "SSLSocket" else "http"
            loc = "/ss?form=login"
            if ABS_LOC:
                loc = "%s://%s%s" % (scheme, host, loc)
            return self._send(302, "<HTML><BODY>Moved</BODY></HTML>", extra={"Location": loc})
        if path == "/ss":
            return self._send(200, LOGIN.format(v=VERSION))
        return self._send(404, "<HTML><BODY>File not found</BODY></HTML>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
