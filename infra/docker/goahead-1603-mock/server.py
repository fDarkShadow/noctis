#!/usr/bin/env python3
# Mock for CVE-2002-1603 — Embedthis GoAhead < 2.1.8 script source disclosure.
#
# GOAHEAD_MODE
#   vuln    : a request for an .asp page with a trailing "\" (%5C) bypasses the
#             script handler and returns the raw page source with its <% %> blocks.
#   patched : 2.1.8 — the same request is refused with 404.
#   raw     : server that returns raw <% %> source for every request (even without
#             the backslash); the feed's control request must keep it from being reported.
# GOAHEAD_SERVER
#   Server header value, default "GoAhead-Webs". Any other value models a web
#   server that is not GoAhead.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("GOAHEAD_MODE", "patched")
SERVER = os.environ.get("GOAHEAD_SERVER", "GoAhead-Webs")
SOURCE = "<html><body><% write(HTTP_AUTHORIZATION); %></body></html>\n"
RENDERED = "<html><body>Welcome</body></html>\n"
PAGES = ("/default.asp", "/treeapp.asp")
NOT_FOUND = "<html><body><h2>Access Error: Page Not Found</h2></body></html>\n"


class Handler(BaseHTTPRequestHandler):
    sys_version = ""

    def version_string(self):
        return SERVER

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if path in ("/", "/index.html"):
            self._send(200, RENDERED)
        elif MODE == "raw" and path.rstrip("\\") in PAGES:
            self._send(200, SOURCE)
        elif path in PAGES:
            self._send(200, RENDERED)
        elif MODE == "vuln" and path.endswith("\\") and path[:-1] in PAGES:
            self._send(200, SOURCE)
        else:
            self._send(404, NOT_FOUND)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
