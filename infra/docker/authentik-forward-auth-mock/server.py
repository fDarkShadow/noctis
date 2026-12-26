#!/usr/bin/env python3
"""nginx in front of authentik forward-auth (CVE-2026-160086): vuln (outpost allows the raw prefix), vuln_raw (the application gets
the raw path), patched (outpost normalises the path), open (no forward-auth)."""
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("AUTHENTIK_MODE", "patched")


def outpost_path(raw):
    """Path as the 2026.8 outpost reads it: %2e is a dot in dot segments, %2f stays encoded."""
    segments = [re.sub("(?i)^%2e%2e$", "..", s) for s in raw.split("/")]
    return posixpath.normpath("/".join(segments))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path.split("?")[0]
        location = posixpath.normpath(unquote(raw))  # what nginx routes on
        if location.startswith("/outpost.goauthentik.io"):
            self._send(404, "Not found")
            return
        allowed = MODE == "open" or (MODE in ("vuln", "vuln_raw") and outpost_path(raw).startswith("/outpost.goauthentik.io"))
        if not allowed:
            start = "/outpost.goauthentik.io/start?rd=http://%s%s" % (self.headers.get("Host", ""), self.path)
            self._send(302, "<html>302 Found</html>", headers=[("Location", start)])
            return
        # vuln_raw: proxy_pass without a URI, so the application gets the raw path and does not know it
        if location != "/" or (MODE == "vuln_raw" and raw != "/"):
            self._send(404, "Not found")
            return
        self._send(200, "<html><head><title>Internal dashboard</title></head><body>protected</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
