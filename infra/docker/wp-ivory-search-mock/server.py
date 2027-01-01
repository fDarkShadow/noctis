#!/usr/bin/env python3
"""Ivory Search mock: the display_posts AJAX action (CVE-2025-63069) and the plugin readme.

IVORY_MODE     vuln (5.5.12, lists posts to anyone) or patched (5.5.13, empty reply)
IVORY_VARIANT  subdir   WordPress under /blog
               noajax   admin-ajax.php answers "0" (action not reachable), readme served
               catchall every path answers an option list, whatever the query
               other    a WordPress without the plugin
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("IVORY_MODE", "patched") == "vuln"
VARIANT = os.environ.get("IVORY_VARIANT", "")
BASE = "/blog" if VARIANT == "subdir" else ""
OPTIONS = '<option value="5" >Custom Search Form</option><option value="6" >Default Search Form</option>'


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
            return self._send(200, OPTIONS)
        if VARIANT != "other" and url.path == BASE + "/wp-content/plugins/add-search-to-menu/readme.txt":
            version = "5.5.12" if VULN else "5.5.13"
            return self._send(200, f"=== Ivory Search - WordPress Search Plugin ===\nStable tag: {version}\n", "text/plain")
        if url.path == BASE + "/wp-admin/admin-ajax.php":
            if VARIANT in ("other", "noajax") or query.get("action") != ["display_posts"]:
                return self._send(400, "0")
            if not VULN:
                return self._send(200, "")
            known = query.get("post_type", ["post"])[0] == "is_search_form"
            return self._send(200, OPTIONS if known else "No posts found")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
