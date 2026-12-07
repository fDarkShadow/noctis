#!/usr/bin/env python3
"""DB2 Monitoring Console (DMC) mock — titleBar.php version page (CVE-2008-7130/7131).

titleBar.php of the real 2.2.25 tarball prints
    <title>DB2 Monitoring Console - OSP</title> … <div id="ApplicationLogo" title="IBM">v2.2.25</div>

DMC_MODE:
  vuln      version 2.2.24 (last affected release)
  old       version 2.1.9 (older minor, component compare must not be textual)
  patched   version 2.2.25 (security update)
  other     another application whose page shows a similar v1.0.0 logo div (no DMC title)
DMC_VERSION: override the reported version.
DMC_DIR: install folder, "" for the web root (default).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DMC_MODE", "patched")
DIR = os.environ.get("DMC_DIR", "").rstrip("/")
VERSION = os.environ.get("DMC_VERSION") or {"vuln": "2.2.24", "old": "2.1.9", "patched": "2.2.25"}.get(MODE, "1.0.0")

PAGE = (
    '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">\n<html>\n<head>\n'
    "<title>%s</title>\n</head>\n<body>\n<table><tr>\n"
    '<td id="TitleBarLogo" align="center" width="180px"><div id="ApplicationLogo" title="IBM">v%s</div></td>\n'
    "</tr></table>\n</body>\n</html>\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == DIR + "/titleBar.php":
            title = "Some Other Console" if MODE == "other" else "DB2 Monitoring Console - OSP"
            self._send(200, PAGE % (title, VERSION))
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
