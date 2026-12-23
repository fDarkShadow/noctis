#!/usr/bin/env python3
"""MembershipWorks on WordPress. Modes: vuln (6.16), patched (6.17), versiononly (6.16, no protected page), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/wp-content/plugins/memberfindme/readme.txt":
            if MODE == "other":
                return self._send(404, "Not found", "text/plain")
            tag = "6.17" if MODE == "patched" else "6.16"
            return self._send(200, "=== MembershipWorks ===\nDonate link: https://membershipworks.com\nStable tag: %s\n" % tag, "text/plain")
        if path == "/" and "rest_route=/wp/v2/pages" in query:
            if MODE == "versiononly":
                return self._send(200, "[]")
            text = "Public intro. [memberonly]secret[\\/memberonly]" if MODE != "patched" else "Public intro. members only, please sign in."
            return self._send(200, '[{"id":4,"content":{"rendered":"<p>%s<\\/p>\\n","protected":false}}]' % text)
        if path == "/" and "rest_route=" in query:
            return self._send(200, "[]")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
