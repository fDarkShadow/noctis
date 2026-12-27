#!/usr/bin/env python3
"""WordPress plugin mock for lot 5375 (CVE-2024-33917, 33920, 33922, 33929, 33939).

PRODUCT   plugin slug served ("other" = another plugin's readme)
LOT_MODE  vuln | patched
PREFIX    optional directory WordPress lives under
NO_PROOF  "1": the active endpoints answer 404 (release reported from its version)
CATCH_ALL "1": every log name and REST route answers like the targeted one
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")
PREFIX = os.environ.get("PREFIX", "")
NO_PROOF = os.environ.get("NO_PROOF") == "1"
CATCH_ALL = os.environ.get("CATCH_ALL") == "1"

# slug: (readme title, contributor, affected release, fixed release, extra description)
PLUGINS = {
    "wti-like-post": ("=== WTI Like Post ===", "webtechideas", "1.4.7", "1.4.8", ""),
    "democracy-poll": ("=== Plugin Name ===", "Tkama", "6.0.3", "6.0.4", "Democracy Poll "),
    "directorist": ("\ufeff=== Directorist - WordPress Business Directory Plugin with Classified Ads Listings ===", "wpwax", "7.8.6", "7.9.0", ""),
    "media-cleaner": ("=== Media Cleaner: Clean your WordPress! ===", "TigrouMeow", "6.7.2", "6.7.3", ""),
    "learning-management-system": ("=== LMS by Masteriyo - WordPress Learning Management System ===", "masteriyo", "1.7.3", "1.7.4", ""),
}


def readme(slug):
    title, author, affected, fixed, extra = PLUGINS[slug]
    version = affected if VULN else fixed
    return (f"{title}\nContributors: {author}\nStable tag: {version}\n\n{extra}Sample readme.\n\n"
            f"== Changelog ==\n\n= {version} =\n* Maintenance release.\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if PRODUCT not in PLUGINS:
            if path.endswith("/readme.txt"):
                return self._send(200, "=== Some Other Plugin ===\nContributors: other\nStable tag: 1.0.0\n")
            return self._send(404, "Not found")
        if path == f"/wp-content/plugins/{PRODUCT}/readme.txt":
            return self._send(200, readme(PRODUCT))
        if NO_PROOF:
            return self._send(404, "Not found")
        logs = "/wp-content/plugins/media-cleaner/logs/"
        if PRODUCT == "media-cleaner" and path.startswith(logs):
            if CATCH_ALL or (VULN and path == logs + "media-cleaner.log"):
                return self._send(200, "2024-03-01 00:00:00: sample entry\n")
            return self._send(404, "Not found")
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if PRODUCT == "learning-management-system" and path == "/" and route.startswith("/masteriyo/v1/"):
            ct = "application/json; charset=UTF-8"
            if CATCH_ALL or (VULN and route == "/masteriyo/v1/notifications"):
                return self._send(200, json.dumps({"meta": {"total": 0, "pages": 0, "current_page": 1, "per_page": 1}},
                                                  separators=(",", ":")), ct)
            if route == "/masteriyo/v1/notifications":
                return self._send(401, '{"code":"masteriyo_user_not_logged_in","data":{"status":401}}', ct)
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}', ct)
        return self._send(404, "Not found")

    do_HEAD = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
