#!/usr/bin/env python3
"""WP Job Portal shortcode pages (CVE-2024-7950).

WPJP_MODE    vuln | patched | readme_only (vulnerable version, page not reachable) |
             echo (every page holds an OPML document) | no_readme (vulnerable, readme.txt blocked) | other (no plugin)
WPJP_PREFIX  optional WordPress directory (e.g. /wordpress)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPJP_MODE", "patched")
PREFIX = os.environ.get("WPJP_PREFIX", "")
VERSION = "2.1.7" if MODE == "patched" else "2.1.6"
OPML = '<?xml version="1.0"?>\n<opml version="1.0"><head><title>Links</title></head></opml>'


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
        if MODE not in ("other", "no_readme") and url.path == PREFIX + "/wp-content/plugins/wp-job-portal/readme.txt":
            return self._send(200, "=== WP Job Portal - A Complete Recruitment System ===\nStable tag: %s\n" % VERSION, "text/plain")
        if url.path != PREFIX + "/" or query.get("pagename") != ["wp-job-portal-jobseeker-controlpanel"] or MODE == "readme_only":
            return self._send(404, "Not found")
        layout = query.get("wpjobportallt", [""])[0]
        body = '<div id="wpjobportal-wrapper"></div>'
        if MODE == "echo" or (MODE in ("vuln", "no_readme") and layout == "../../../../../../wp-links-opml"):
            body += OPML
        self._send(200, "<html><body>%s</body></html>" % body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
