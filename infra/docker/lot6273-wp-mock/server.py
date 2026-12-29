#!/usr/bin/env python3
"""WordPress mock for CVE-2025-13071, 13072, 13073, 13355 and 1401.

LOT_MODE: vuln | patched | other | echo (every reply echoes the request raw).
LOT_PRODUCT: cam | shortify | handl | clickinfo. LOT_VERSION overrides the announced version.
LOT_PAGE=none publishes no shortcode page and hides the report form, LOT_PAGE=second
only answers the second shortcode search; LOT_SUBDIR serves
WordPress under that directory.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, unquote_plus, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("LOT_MODE", "patched")
PRODUCT = os.environ.get("LOT_PRODUCT", "")
VERSION = os.environ.get("LOT_VERSION", "")
PAGE = os.environ.get("LOT_PAGE", "main")
SUBDIR = os.environ.get("LOT_SUBDIR", "")

# product -> (slug, readme head, vulnerable version, fixed version)
PLUGINS = {
    "cam": ("custom-admin-menu", "=== Plugin Name ===\nContributors: duogeek\n\nCustom Admin Menu is a plugin.\n", "1.0", "1.0.1"),
    "shortify": ("url-shortify", "=== URL Shortify - Simple, Powerful and Easy URL Shortener Plugin For WordPress ===\n", "1.11.3", "1.11.4"),
    "handl": ("handl-utm-grabber", "=== HandL UTM Grabber / Tracker===\n", "2.8", "2.8.1"),
    "clickinfo": ("wp-click-info", "=== Plugin Name ===\nContributors: saquery.com\nTags: Click Counter, Link Analytics\n", "2.7.4", "2.7.5"),
}
FIELDS = ("utm_source", "utm_medium", "utm_term", "utm_content", "utm_campaign", "gclid")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self, path):
        if not SUBDIR:
            return path
        return path[len(SUBDIR):] if path.startswith(SUBDIR + "/") else None

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html>%s</html>" % unquote(unquote(self.path)))
        path = self._path(url.path)
        if path is None or MODE == "other":
            if path and path.endswith("readme.txt"):
                return self._send(200, "=== Akismet Anti-spam ===\nStable tag: 0.1\n", "text/plain")
            return self._send(404, "Not found")
        slug, head, old, new = PLUGINS[PRODUCT]
        version = VERSION or (old if MODE == "vuln" else new)
        if path == "/wp-content/plugins/%s/readme.txt" % slug:
            return self._send(200, "%sStable tag: %s\n\n== Changelog ==\n\n= %s =\nLast.\n\n== Upgrade Notice ==\n\n= 99.0 =\nSoon.\n" % (head, version, version), "text/plain")
        query = parse_qs(url.query, keep_blank_values=True)
        if PRODUCT == "handl" and path == "/":
            if "rest_route" in query:
                term = query.get("search", [""])[0]
                ids = {"[gclid": 7, "[handl_url": 8} if PAGE == "second" else {"[utm_": 7, "[handl_landing_page": 8}
                found = PAGE != "none" and term in ids
                return self._send(200, '[{"id":%d}]' % ids[term] if found else "[]", "application/json")
            page = query.get("page_id", [""])[0] if PAGE != "none" else ""
            if page == "7":
                values = []
                for name in FIELDS:
                    if name in query:
                        value = query[name][0]
                        # vulnerable: escape, then URL-decode; fixed: strip and escape
                        values.append(unquote(html.escape(value)) if MODE == "vuln" else html.escape(re.sub(r"%[0-9a-fA-F]{2}", "", value)))
                return self._send(200, "<p>Source: %s</p>" % " ".join(values))
            if page == "8":
                current = "http://%s%s" % (self.headers.get("Host", ""), self.path)
                return self._send(200, "<p>Landing: %s</p>" % (unquote_plus(current) if MODE == "vuln" else html.escape(current)))
            return self._send(200, "<html><body>Blog</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "echo":
            return self._send(200, "<html>%s</html>" % unquote_plus(data))
        path = self._path(url.path)
        if (PRODUCT == "clickinfo" and MODE != "other" and PAGE != "none"
                and path == "/wp-content/plugins/wp-click-info/wp-click-info-filter.php"):
            value = parse_qs(data, keep_blank_values=True).get("d1", [""])[0]
            if MODE != "vuln":
                value = html.escape(value)
            return self._send(200, '<form method="POST">\n<input name="d1" class="d" title="Day" value="%s" />.\n'
                                   '<input name="txt_filter2" id="txt_filter2" value="" />\n</form>' % value)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
