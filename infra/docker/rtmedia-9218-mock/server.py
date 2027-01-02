#!/usr/bin/env python3
"""rtMedia WordPress plugin mock (CVE-2025-9218).

RTMEDIA_MODE
  vuln      rtMedia 4.7.3 with GoDAM active
  patched   rtMedia 4.7.4
  inactive  4.7.3, GoDAM installed but not active
  no_media  4.7.3, no public media, GoDAM installed (version finding only)
  no_godam  4.7.3, no public media, no GoDAM
  open      every edit context is answered, posts included (control must suppress it)
  other     not WordPress
"""
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RTMEDIA_MODE", "patched")

README = "=== rtMedia for WordPress, BuddyPress and bbPress ===\nContributors: rtcamp\nStable tag: {}\n\n== Description ==\n"
GODAM = "=== GoDAM - Video Hosting ===\nContributors: rtcamp\nStable tag: 1.4.0\n"
REFUSED = '{"code":"rest_forbidden_context","message":"Sorry, you are not allowed to edit this post.","data":{"status":401}}'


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
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        edit = query.get("context", [""])[0] == "edit"
        if MODE == "other":
            return self._send(404, "Not found", "text/plain")
        if url.path == "/wp-content/plugins/buddypress-media/readme.txt":
            return self._send(200, README.format("4.7.4" if MODE == "patched" else "4.7.3"), "text/plain")
        if url.path == "/wp-content/plugins/godam/readme.txt" and MODE != "no_godam":
            return self._send(200, GODAM, "text/plain")
        if route == "/wp/v2/media":
            return self._send(200, "[]" if MODE in ("no_media", "no_godam") else '[{"id":11},{"id":8}]')
        if route == "/wp/v2/posts" and edit:
            if MODE == "open":
                return self._send(200, '[{"id":1,"title":{"raw":"a","rendered":"a"}}]')
            return self._send(401, REFUSED)
        if route.startswith("/wp/v2/media/") and edit:
            # inactive: GoDAM installed but not active
            if MODE in ("vuln", "open"):
                return self._send(200, '{"id":11,"title":{"raw":"pic","rendered":"pic"}}')
            return self._send(401, REFUSED)
        self._send(404, '{"code":"rest_no_route"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
