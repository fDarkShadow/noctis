#!/usr/bin/env python3
"""LibreCrawl login page, guest login and crawl resume endpoint (replies copied from v2.61 and v2.70).

LIBRECRAWL_MODE: vuln | patched    LIBRECRAWL_GUEST: off disables guest login
LIBRECRAWL_PRODUCT: other serves another application on the same paths
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("LIBRECRAWL_MODE", "patched") == "vuln"
GUEST = os.environ.get("LIBRECRAWL_GUEST", "") != "off"
TITLE = "Login - Example" if os.environ.get("LIBRECRAWL_PRODUCT") == "other" else "Login - LibreCrawl"
COOKIE = "session=eyJ0aWVyIjoiZ3Vlc3QifQ.mock.sig"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", cookie=None):
        body = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if cookie:
            self.send_header("Set-Cookie", cookie + "; HttpOnly; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/login":
            self._send(200, "<html><head><title>%s</title></head></html>" % TITLE, "text/html")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/api/guest-login":
            if not GUEST:
                return self._send(200, {"success": False, "message": "Guest login is disabled"})
            return self._send(200, {"success": True, "message": "Logged in as guest"}, cookie=COOKIE)
        if self.path == "/api/crawls/2147483647/resume":
            if COOKIE not in (self.headers.get("Cookie") or ""):
                return self._send(401, {"success": False, "error": "Authentication required"})
            if VULN:
                return self._send(200, {"success": False, "message": "Cannot resume this crawl - not found"})
            return self._send(404, {"success": False, "error": "Crawl not found"})
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
