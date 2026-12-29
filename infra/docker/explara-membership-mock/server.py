#!/usr/bin/env python3
"""WordPress with the Explara Membership plugin (CVE-2025-23583).

EXPLARA_MODE     vuln prints `from` raw in the sign-in links, patched escapes it
EXPLARA_PREFIX   directory WordPress lives under (default "")
EXPLARA_PAGE     "0" removes the sign-in page, leaving only the readme
EXPLARA_VERSION  readme stable tag (default 0.0.7)
EXPLARA_ECHO     "1" answers every path by echoing the raw query (not this product)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("EXPLARA_MODE", "patched") == "vuln"
PREFIX = os.environ.get("EXPLARA_PREFIX", "")
PAGE = os.environ.get("EXPLARA_PAGE", "1") == "1"
VERSION = os.environ.get("EXPLARA_VERSION", "0.0.7")
ECHO = os.environ.get("EXPLARA_ECHO", "") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if ECHO:
            return self._send(200, '<a href="?' + unquote(url.query) + '">here</a>')
        if url.path == PREFIX + "/wp-content/plugins/explara-membership/readme.txt":
            readme = "=== Explara Membership ===\nContributors: explara2017\nStable tag: " + VERSION + "\n"
            return self._send(200, readme, "text/plain")
        if PAGE and url.path == PREFIX + "/" and query.get("pagename") == ["membership-portal-account"]:
            value = query.get("from", [""])[0]
            # WordPress adds slashes to quotes; the plugin escapes nothing.
            value = value.replace('"', '\\"') if VULN else html.escape(value)
            link = "http://site.invalid/?page_id=5?page=forgot-password&#038;from=" + value
            return self._send(200, '<div class="explara-container" id="exp-member-account-container-signin">\n'
                                   '<a href="' + link + '">Forgot Password?</a>\n</div>')
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
