#!/usr/bin/env python3
# WordPress mock: WP Social Ninja (CVE-2025-64375), InstaWP Connect (CVE-2025-66068), Stockie Extra (CVE-2025-64225).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("LOT6316_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")

PLUGINS = {
    "ninja": ("wp-social-reviews", "WP Social Ninja - Embed Social Feeds", "3.20.1", "3.20.2"),
    "instawp": ("instawp-connect", "InstaWP Connect - 1-click WP Staging & Migration", "0.1.1.9", "0.1.2.0"),
    "stockie": ("stockie-extra", "Stockie Extra", "1.2.11", "1.2.12"),
}
TEMPLATES = ('{"message":"success","connected_platform_sections":{"reviews":false,"testimonial":false},'
             '"all_valid_platforms":[],"items":{"total":0,"data":[]},"total_items":0}')
FORBIDDEN = '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}'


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
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, title, old, new = PLUGINS[PRODUCT]
        version = old if VULN else new
        if MODE == "other":
            title = "Another Plugin"
        path, _, query = self.path.partition("?")
        if PRODUCT == "ninja" and MODE != "other" and (
                path == "/wp-json/wpsocialreviews/v2/templates" or "rest_route=/wpsocialreviews/v2/templates" in query):
            # MODE "noroute": readme only, the route is filtered
            if MODE == "noroute":
                return self._send(404, "Not found")
            return self._send(200 if VULN else 401, TEMPLATES if VULN else FORBIDDEN, "application/json")
        if MODE in ("asset", "libs"):
            if path == "/":
                name = "assets/js/front.js" if MODE == "asset" else "assets/vendor/thing.js"
                ver = version if MODE == "asset" else "1.0.2"
                return self._send(200, '<html><script src="/wp-content/plugins/%s/%s?ver=%s"></script>'
                                  '<script src="/wp-content/plugins/%s/assets/js/swiper.min.js?ver=1.0.1"></script></html>'
                                  % (slug, name, ver, slug))
            return self._send(404, "Not found")
        if path == "/wp-content/plugins/%s/readme.txt" % slug:
            return self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n\n== Description ==\n"
                              % (title, version), "text/plain")
        if path == "/":
            return self._send(200, "<html><body>WordPress</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
