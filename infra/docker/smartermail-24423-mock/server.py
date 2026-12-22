#!/usr/bin/env python3
"""SmarterMail mock for CVE-2026-24423 (anonymous ConnectToHub).

Behaviour of the official 100.0.9504 / 100.0.9511 images after the setup wizard.

Env:
  SMARTERMAIL_MODE     vuln | patched (default build 9504 / 9511)
  SMARTERMAIL_VERSION  stProductVersion value, overrides the mode default
  SMARTERMAIL_PAGE     smartermail (default) | other
  SMARTERMAIL_HUB      "" | blocked (the connect-to-hub path answers 404, e.g. a proxy rule)
"""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SMARTERMAIL_MODE", "patched") == "vuln"
VERSION = os.environ.get("SMARTERMAIL_VERSION") or ("100.0.9504" if VULN_MODE else "100.0.9511")
PAGE = os.environ.get("SMARTERMAIL_PAGE", "smartermail")
HUB = os.environ.get("SMARTERMAIL_HUB", "")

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
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length)
        if path != "/api/v1/settings/sysadmin/connect-to-hub" or HUB == "blocked":
            self._send(404, '{"success":false,"message":"Not found"}')
            return
        if not VULN_MODE:
            self._send(400, '{"message":"Setup already completed","success":false}')
            return
        try:
            hub = json.loads(raw)["hubAddress"]
            if hub.startswith(("http://", "https://")):
                req = urllib.request.Request(
                    hub + "/web/api/node-management/setup-initial-connection",
                    data=raw, headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=5).read()
        except Exception:
            pass
        self._send(400, '{"message":"Encountered an exception","success":false}')

    def do_GET(self):
        path = self.path.split("?", 1)[0].split("#", 1)[0].lower()
        if path in ("/interface/root", "/"):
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
