#!/usr/bin/env python3
"""WordPress plugins of lot 6548 (CVE-2025-62895/62897/62902/62922/62944).

MOCK_PLUGIN  slug of the plugin served
MOCK_MODE    vuln | patched | readme (vulnerable readme, requests blocked) | inactive (readme present, plugin
             ignored) | empty (vulnerable, no data) | other (readme of another plugin)
MOCK_MARKUP  "class-first": popup preview markup as recent WordPress prints it
MOCK_PREFIX  optional WordPress directory, e.g. /blog
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PLUGIN = os.environ.get("MOCK_PLUGIN", "")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# slug: (readme title, last affected release, first fixed release)
PLUGINS = {
    "atarim-visual-collaboration": ("=== Visual Website Collaboration, Feedback & Project Management - Atarim ===", "4.2.1", "4.2.2"),
    "wp-recipe-maker": ("=== WP Recipe Maker ===", "10.0.4", "10.1.0"),
    "wp-popup-builder": ("====== WP Popup Builder - Popup Forms and Marketing Lead Generation ========", "1.3.8", "1.3.9"),
    "export-categories": ("=== Export Categories ===", "1.0", "1.1"),
    "mstw-csv-exporter": ("=== MSTW CSV EXPORTER ===", "1.4", "1.5"),
}
PAGE = "<!DOCTYPE html><html><head><title>Lab</title></head><body><p>Site page</p></body></html>"
POPUP = '<!DOCTYPE html><html><body><div data-option="1" class="wppb-popup-open popup active"><span>Draft offer</span></div></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _route(self, form):
        url = urlsplit(self.path)
        title, affected, fixed = PLUGINS[PLUGIN]
        if url.path == f"{PREFIX}/wp-content/plugins/{PLUGIN}/readme.txt":
            if MODE == "other":
                title = "=== Another Plugin ==="
            version = fixed if MODE == "patched" else affected
            return self._send(200, f"{title}\nContributors: lab\nStable tag: {version}\n\n== Description ==\n", "text/plain")
        if url.path != f"{PREFIX}/":
            return self._send(404, "Not found", "text/plain")
        query = parse_qs(url.query)
        active = MODE in ("vuln", "empty")
        if PLUGIN == "wp-popup-builder" and "wppb_preview" in query:
            if MODE == "readme":
                return self._send(403, "Forbidden", "text/plain")
            if MODE == "vuln" and query["wppb_preview"] == ["3"]:
                body = POPUP
                if os.environ.get("MOCK_MARKUP") == "class-first":
                    body = body.replace('data-option="1" class="wppb-popup-open popup active"',
                                        'class="wppb-popup-open popup active" data-option="1"')
                return self._send(200, body)
        if PLUGIN == "export-categories" and query.get("page") == ["export-categories-admin_home"] and "download" in form:
            if MODE == "readme":
                return self._send(403, "Forbidden", "text/plain")
            if active:
                xml = '<?xml version="1.0" encoding="UTF-8" ?>\n<rss version="2.0"><channel><wp:wxr_version>1.2</wp:wxr_version></channel></rss>'
                return self._send(200, xml, "text/xml; charset=UTF-8",
                                  [("Content-Disposition", "attachment; filename=lab.wordpress_categories.2027-01-01.xml")])
        if PLUGIN == "mstw-csv-exporter" and "mstw_csvx_post_type" in query and "action" in query:
            if MODE == "readme":
                return self._send(403, "Forbidden", "text/plain")
            if MODE == "empty":
                return self._send(200, "")
            if MODE == "vuln":
                name = query["mstw_csvx_post_type"][0]
                return self._send(200, "venue_title,venue_slug\nStadium,stadium\n", "text/csv",
                                  [("Content-Disposition", f"attachment; filename={name}-20270101-000000-export.csv")])
        return self._send(200, PAGE)

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode(errors="replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
