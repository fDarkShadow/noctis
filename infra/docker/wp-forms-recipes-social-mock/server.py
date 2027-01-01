#!/usr/bin/env python3
"""WordPress mock for CVE-2025-68582, -68586, -68589, -68594 and -68595: plugin readmes and the Social Photo Feed routes.

WPFRS_MODE     vuln or patched (release announced by the readme)
WPFRS_PLUGIN   plugin slug installed
WPFRS_VARIANT  subdir    WordPress under /blog
               routefix  Social Photo Feed that hands out a nonce but refuses it (1.8)
               catchall  every path answers the same HTML page holding a readme-like text
               other     the readme path holds another plugin's readme
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPFRS_MODE", "patched") == "vuln"
PLUGIN = os.environ.get("WPFRS_PLUGIN", "cooked")
VARIANT = os.environ.get("WPFRS_VARIANT", "")
BASE = "/blog" if VARIANT == "subdir" else ""
NONCE = "0a1b2c3d4e"
ROUTE = "/trustindex_feed_hook_instagram/"

# slug: (readme title, contributors, readme file, vulnerable release, fixed release)
PLUGINS = {
    "funnelforms-free": ("Funnelforms Free - Multi Step Form Builder", "Funnelforms", "readme.txt", "3.8.3", "5.0.0"),
    "cooked": ("Cooked - Recipe Management", "xjsv, boxystudio", "readme.txt", "1.11.3", "1.11.4"),
    "wptelegram-widget": ("WP Telegram Widget and Join Link", "wpsocio", "README.txt", "2.2.12", "2.2.13"),
    "social-polls-by-opinionstage": ("Poll, Survey & Quiz Maker Plugin by Opinion Stage", "opinionstage", "readme.txt", "19.12.0", "19.12.1"),
    "social-photo-feed-widget": ("Widgets for Social Photo Feed", "trustindex", "readme.txt", "1.7.7", "1.8.2"),
}
TITLE, AUTHORS, README, OLD, NEW = PLUGINS[PLUGIN]
if VARIANT == "routefix":
    OLD = "1.8"


def readme(title, authors, version):
    return f"\ufeff=== {title} ===\nContributors: {authors}\nStable tag: {version}\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "catchall":
            return self._send(200, "<!DOCTYPE html>\n<html><body>\n" + readme(TITLE, AUTHORS, OLD) + "</body></html>")
        route = query.get("rest_route", [""])[0]
        if PLUGIN == "social-photo-feed-widget" and VARIANT != "other" and url.path == BASE + "/" and route.startswith(ROUTE):
            if route == ROUTE + "get-token":
                return self._send(200, '{"nonce":"%s"}' % NONCE, "application/json")
            if route == ROUTE + "troubleshooting" and VULN and VARIANT != "routefix" and query.get("nonce") == [NONCE]:
                return self._send(200, "<pre>URL: x\nWP Table Prefix: wp_\nPlugin: Widgets for Social Photo Feed\n</pre>")
            return self._send(403, '{"error":"Invalid nonce"}', "application/json")
        if url.path == f"{BASE}/wp-content/plugins/{PLUGIN}/{README}":
            if VARIANT == "other":
                return self._send(200, readme("Some Other Plugin", "someone", "1.0.0"), "text/plain")
            return self._send(200, readme(TITLE, AUTHORS, OLD if VULN else NEW), "text/plain")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
