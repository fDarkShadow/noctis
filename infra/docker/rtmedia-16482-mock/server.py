#!/usr/bin/env python3
# Mock for CVE-2026-16482 — rtMedia SQL injection through context[compare] on a page holding an rtMedia shortcode.
# Behaviour observed on WordPress 6.8 with rtMedia 4.7.11 / 4.7.12.
#
# RTM_MODE    vuln | patched
# RTM_VERSION version announced by readme.txt
# RTM_PREFIX  optional directory WordPress lives under, e.g. /wordpress
# RTM_PROOF   "off": no public page holds a shortcode (version only)
# RTM_PRODUCT "other": another plugin's readme under the same path
# RTM_ECHO    "1": every page lists media whatever the condition (must stay a version result)
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("RTM_MODE", "patched") == "vuln"
VERSION = os.environ.get("RTM_VERSION", "4.7.12")
PREFIX = os.environ.get("RTM_PREFIX", "")
PROOF = os.environ.get("RTM_PROOF", "on") != "off"
OTHER = os.environ.get("RTM_PRODUCT") == "other"
ECHO = os.environ.get("RTM_ECHO") == "1"
ITEM = '<li class="rtmedia-list-item" id="1" data-media_type="photo">sample photo</li>'


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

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
        if url.path == PREFIX + "/wp-content/plugins/buddypress-media/readme.txt":
            title = "Some Other Plugin" if OTHER else "rtMedia for WordPress, BuddyPress and bbPress"
            return self._send(200, f"=== {title} ===\nContributors: rtcamp\nStable tag: {VERSION}\n\n"
                                   f"== Changelog ==\n\n= {VERSION} =\n* Release.\n", "text/plain")
        if url.path != PREFIX + "/":
            return self._send(404, "Not found")
        route = query.get("rest_route", [""])[0]
        if route == "/wp/v2/pages":
            return self._send(200, '[{"id":5}]' if PROOF else "[]", "application/json")
        if route == "/wp/v2/posts":
            return self._send(200, "[]", "application/json")
        items = ""
        compare = query.get("context[compare]", [""])[0]
        on_page = PROOF and query.get("page_id") == ["5"] and query.get("rtmedia_shortcode") == ["true"]
        if on_page and (ECHO or (VULN and compare == "IN (0) OR 1337*3=4011 AND privacy=0 ORDER BY media_id DESC LIMIT 1#")):
            items = ITEM
        return self._send(200, f'<html><body><ul class="rtmedia-list">{items}</ul></body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
