#!/usr/bin/env python3
# Mock for CVE-2009-4490 / CVE-2009-4491 — thttpd / mini_httpd Server banner.
# The bug (escape sequences written to the log) has no server-side reply, so
# the mock only serves a page with the configured Server header.
# TH4490_SERVER: Server header value (default "thttpd/2.26 05mar2012"; the vuln image sets 2.25b)
# TH4490_BODY:   page body (default a decoy that quotes a vulnerable banner,
#   proving the feed reads only the header block)
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

SERVER = os.environ.get("TH4490_SERVER", "thttpd/2.26 05mar2012")
BODY = os.environ.get(
    "TH4490_BODY",
    "<html><body>Server: thttpd/2.19 19oct00 (example in the docs)</body></html>",
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def do_GET(self):
        body = BODY.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
