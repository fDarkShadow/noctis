#!/usr/bin/env python3
"""Sun Java System Access Manager / OpenSSO mock (CVE-2010-4444).

Serves <prefix>/UI/Login.jsp with the X-DSAMEVersion header the feed reads.
Vuln mode: Access Manager 7.1. Patched mode: Oracle OpenSSO 9.5 (not affected).
OPENSSO_DSAME overrides the header value, OPENSSO_PRODUCT=am|opensso picks the page
name (am = "Sun Java System Access Manager", opensso = "OpenSSO", none = a page
naming neither), OPENSSO_PREFIX the mount point (default /amserver).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("OPENSSO_MODE", "patched") == "vuln"
DSAME = os.environ.get("OPENSSO_DSAME") or ("7.1" if VULN_MODE else "Oracle OpenSSO 9.5 Build 1(2011-June-8 05:24)")
PRODUCT = os.environ.get("OPENSSO_PRODUCT") or ("am" if VULN_MODE else "opensso")
PREFIX = os.environ.get("OPENSSO_PREFIX", "/amserver").rstrip("/")
NAMES = {"am": "Sun Java System Access Manager", "opensso": "OpenSSO", "none": "Generic Login Portal"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == PREFIX + "/UI/Login.jsp":
            page = "<html><head><title>%s</title></head><body><h1>%s login</h1></body></html>" % (
                NAMES.get(PRODUCT, NAMES["none"]), NAMES.get(PRODUCT, NAMES["none"]))
            self._send(200, page, extra={"X-DSAMEVersion": DSAME})
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
