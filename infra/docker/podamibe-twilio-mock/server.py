#!/usr/bin/env python3
"""WordPress with Podamibe Twilio Private Call (CVE-2025-23742).

PTW_MODE    vuln     1.0.1: the dial callback page prints DialCallStatus verbatim
            patched  a later release that escapes it
            readme   1.0.1 announced, callback page not published (version fallback)
            echo     a server without the plugin that echoes DialCallStatus on every page
            other    a WordPress without the plugin
PTW_PREFIX  optional directory WordPress lives under
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PTW_MODE", "patched")
PREFIX = os.environ.get("PTW_PREFIX", "")
README = "/wp-content/plugins/podamibe-twilio-private-call/readme.txt"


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
        query = parse_qs(url.query, keep_blank_values=True)
        status = query.get("DialCallStatus", [""])[0]
        if MODE == "echo":
            return self._send(200, status)
        if MODE != "other" and url.path == PREFIX + README:
            version = "1.0.2" if MODE == "patched" else "1.0.1"
            return self._send(200, "=== Podamibe Twilio Private Call ===\nStable tag: %s\n" % version, "text/plain")
        if url.path == PREFIX + "/" and query.get("pagename") == ["twilio-dial-callback"]:
            if MODE == "vuln":
                return self._send(200, status)
            if MODE == "patched":
                return self._send(200, html.escape(status))
        if url.path == PREFIX + "/" and "pagename" not in query:
            return self._send(200, "<html><body>A WordPress site</body></html>")
        self._send(404, "<html><body>Page not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
