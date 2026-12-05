#!/usr/bin/env python3
# Mock for the Debut embedded httpd (Brother printers) denial-of-service feed
# (tests/vulnerabilities/brother/debut-httpd-dos.yaml — CVE-2017-12568 and
# CVE-2017-16249).
#
# Both modes serve the same small Brother status page. The only difference is
# the Server: header the embedded web server advertises:
#   vuln    — "debut/1.20" (the last affected release)
#   patched — "debut/1.30" (a fixed firmware)
# DEBUT_SERVER overrides the header value, to try other banner forms by hand.
# The mock never implements the hang itself: the feed only reads the headers.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("DEBUT_MODE", "patched") == "vuln"
SERVER = os.environ.get("DEBUT_SERVER") or ("debut/1.20" if VULN_MODE else "debut/1.30")

PAGE = (
    "<html><head><title>Brother HL-L2340D series</title></head><body>"
    "<h1>Status</h1><p>Device Status: Sleep</p>"
    "<a href=\"/general/status.html\">Status</a>"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/general/status.html"):
            self._send(200, PAGE)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
