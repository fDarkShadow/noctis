#!/usr/bin/env python3
# Mock for CVE-2026-78006 — The Events Calendar readme.txt version test.
#
# TEC_VERSION version announced by the readme (vuln default 6.17.4, patched 6.17.4.1)
# TEC_PREFIX  optional directory WordPress lives under, e.g. /blog
# TEC_PRODUCT "other": another plugin's readme under the same path
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("TEC_MODE", "patched") == "vuln"
VERSION = os.environ.get("TEC_VERSION", "6.17.4" if VULN else "6.17.4.1")
PREFIX = os.environ.get("TEC_PREFIX", "")
TITLE = "Some Other Plugin" if os.environ.get("TEC_PRODUCT") == "other" else "The Events Calendar"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if urlsplit(self.path).path == PREFIX + "/wp-content/plugins/the-events-calendar/readme.txt":
            code, body = 200, (f"=== {TITLE} ===\n\nContributors: theeventscalendar\nStable tag: {VERSION}\n\n"
                               f"== Changelog ==\n\n= [{VERSION}] 2026-09-10 =\n\n* Release.\n")
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
