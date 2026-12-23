#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: newest entry build 1105; patched: build 1156 above the same history. MOCK_VARIANT=other: another release page.
VULN = os.environ.get("SPARKVIEW_MODE", "patched") == "vuln"
OTHER = os.environ.get("MOCK_VARIANT") == "other"
OLD = "<article>\n\t<header>build 1105, September 19, 2025</header>\n</article>\n"
NEW = "<article>\n\t<header>7.4, build 1156, December 22, 2026</header>\n</article>\n"
# MOCK_VARIANT=unnumbered: a 6.x gateway, whose headers carry a version and no build.
OLD_ENTRY = "<article>\n\t<header>6.1.0 January 10, 2022</header>\n</article>\n" if os.environ.get("MOCK_VARIANT") == "unnumbered" else OLD
TITLE = "Other Product" if OTHER else "Spark View"
PAGE = ("<!DOCTYPE HTML>\n<html><head><title>What's new</title></head><body>\n"
        "<h2>Version History and Release Notes for " + TITLE + "</h2>\n" + ("" if VULN else NEW) + OLD_ENTRY + "</body></html>\n")


class Handler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/new.html":
            self._send(200, PAGE)
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
