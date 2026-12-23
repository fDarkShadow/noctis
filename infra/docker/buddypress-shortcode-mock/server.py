#!/usr/bin/env python3
"""BuddyPress bp-message cookie (CVE-2024-11976). BP_MODE: vuln (14.3.3), plain (14.3.3 without
permalinks), legacy (14.3.3 on a theme without HTML5 captions), nonotice (14.3.3, activity directory off), patched (14.3.4) or echo (a page that
reflects the cookie as sent)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("BP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        version = "14.3.4" if MODE == "patched" else "14.3.3"
        if url.path == "/wp-content/plugins/buddypress/readme.txt" and MODE != "echo":
            return self._send(200, f"=== BuddyPress ===\nContributors: x\nStable tag:        {version}\n", "text/plain")
        cookie = unquote(self.headers.get("Cookie", "").partition("bp-message=")[2])
        if MODE == "echo":
            return self._send(200, "<html>" + cookie + "</html>")
        directory = "/?bp_activities=1" if MODE == "plain" else "/activity/"
        if MODE == "nonotice" or self.path != directory:
            return self._send(404, "Not found")
        notice = ""
        found = re.fullmatch(r'\[caption width="99" caption="(\w+)"\]x\[/caption\]', cookie)
        if MODE == "legacy" and found:
            notice = f'<div style="width: 109px" class="wp-caption alignnone">x<p class="wp-caption-text">{found.group(1)}</p></div>'
        if MODE in ("vuln", "plain") and found:
            notice = ('<aside class="bp-template-notice error"><figure style="width: 99px" class="wp-caption alignnone">x'
                      f'<figcaption class="wp-caption-text">{found.group(1)}</figcaption></figure></aside>')
        self._send(200, f'<div id="buddypress">{notice}</div>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
