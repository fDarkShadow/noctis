#!/usr/bin/env python3
"""SmarterMail mock for CVE-2026-23760.

Serves the web interface shell (/interface/root) with the build number in
stProductVersion, as MailService.dll renders it. The feed must never call the
force-reset-password API: on a real vulnerable build that request overwrites the
system administrator password. If anything posts to it, the mock records the reset and
stops serving the version (500), so a feed that regresses to the exploit request fails
its expected_result: vulnerable hosts.

Env:
  SMARTERMAIL_MODE     vuln | patched (default build 9504 / 9511)
  SMARTERMAIL_VERSION  stProductVersion value, overrides the mode default
  SMARTERMAIL_PAGE     smartermail (default) | other — "other" serves a non-SmarterMail
                       page that still carries a stProductVersion variable
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SMARTERMAIL_MODE", "patched") == "vuln"
VERSION = os.environ.get("SMARTERMAIL_VERSION") or ("100.0.9504" if VULN_MODE else "100.0.9511")
PAGE = os.environ.get("SMARTERMAIL_PAGE", "smartermail")
STATE = {"reset": False}

SHELL = """<!DOCTYPE html>
<html ng-app="smartermail" ng-cloak ng-strict-di>
<head>
\t<!-- Copyright (c) SmarterTools Inc.  All Rights Reserved. -->
\t<meta charset="utf-8">
\t<meta name="robots" content="noindex,nofollow">
\t<meta name="viewport" content="width=device-width, initial-scale=1.0">
\t<title page-title></title>
\t<script>
\t\tvar htmlCacheBustQs = "cachebust=63902418230";
\t\tvar languageCacheBustQs = "cachebust=63902418230";
\t\tvar cssVersion = "63902418230";
\t\tvar stProductVersion = "%s";
\t\tvar stProductBuild = "%s";
\t\tvar stSiteRoot = "/";
\t\tvar stOS = "linux";
\t\tvar stHA = false;
\t</script>
</head>
<body><div ui-view></div></body>
</html>
"""

OTHER = """<!DOCTYPE html>
<html ng-app="webmail">
<head><title>Webmail</title>
<script>var stProductVersion = "%s";</script>
</head><body></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        path = self.path.split("?", 1)[0].lower()
        if path == "/api/v1/auth/force-reset-password":
            length = int(self.headers.get("Content-Length", 0) or 0)
            self.rfile.read(length)
            STATE["reset"] = True
            if VULN_MODE:
                self._send(200, '{"username":"","errorCode":"","errorData":"","debugInfo":"check1\\r\\ncheck4.2\\r\\ncheck5.2\\r\\ncheck6.2\\r\\ncheck7.2\\r\\ncheck8.2\\r\\n","success":true,"resultCode":200}')
            else:
                self._send(400, '{"username":"","errorCode":"","errorData":"","debugInfo":"check1\\r\\ncheck4.2\\r\\ncheck5.2\\r\\n","success":false,"resultCode":400,"message":"Invalid input parameters"}')
        else:
            self._send(404, '{"success":false,"message":"Not found"}')

    def do_GET(self):
        path = self.path.split("?", 1)[0].split("#", 1)[0].lower()
        if path in ("/interface/root", "/"):
            if STATE["reset"]:
                self._send(500, "admin password was reset by a scan", "text/plain")
                return
            if path == "/":
                self.send_response(302)
                self.send_header("Location", "/interface/root")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            build = VERSION.split(".")[2] if VERSION.count(".") >= 2 else ""
            tpl = SHELL % (VERSION, build) if PAGE == "smartermail" else OTHER % VERSION
            self._send(200, tpl, "text/html; charset=utf-8")
        else:
            self._send(404, '{"success":false,"message":"Not found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
