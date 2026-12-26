#!/usr/bin/env python3
"""WordPress plugins of CVE-2024-6265 / 6313 / 6314 / 6330.

LOT4054_MODE: vuln, patched, other (unrelated readme and pages), catchall (answers every
request with a page quoting every marker).
LOT4054_VARIANT: active (default), versiononly (no proof, readme only), activeonly (no readme),
slow (every users list reply takes 4.5 s, no readme).
LOT4054_PREFIX: WordPress sub-directory. LOT4054_POST: id of the only published post.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT4054_MODE", "patched")
VARIANT = os.environ.get("LOT4054_VARIANT", "active")
PREFIX = os.environ.get("LOT4054_PREFIX", "")
POST = os.environ.get("LOT4054_POST", "1")
ACTIVE = MODE == "vuln" and VARIANT not in ("versiononly", "slow")
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n<head>\n<title>Links for test</title>\n'
        '<!-- generator="WordPress/6.5" -->\n</head>\n<body>\n</body>\n</opml>\n')
READMES = {
    "userswp": ("UsersWP - Front-end login form, User Registration, User Profile", "1.2.10", "1.2.11"),
    "forms-gutenberg": ("Gutenberg Forms - WordPress Form Builder Plugin", "2.2.9", "2.3.0"),
    "iq-testimonials": ("IQ Testimonials", "2.2.7", "2.2.8"),
    "geo-my-wp": ("GEO my WP", "4.5.0.1", "4.5.0.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _catchall(self):
        self._send(200, '<html><body class="uwp_users_page">'
                   + "".join("<p>=== %s ===</p><p>Stable tag: %s</p>" % (t, v) for t, v, _ in READMES.values())
                   + OPML)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._catchall()
        if MODE == "other":
            if url.path.endswith("/readme.txt"):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            return self._send(200, "<body class=\"home\">welcome</body>")
        if url.path == PREFIX + "/" and query.get("rest_route") == ["/wp/v2/posts"]:
            return self._send(200, '[{"id":%s}]' % POST, "application/json")
        if url.path == PREFIX + "/" and query.get("pagename") == ["users"]:
            sleep = re.fullmatch(r"user_id,\(SELECT 1 FROM \(SELECT SLEEP\((\d+)\)\)\w+\)_asc",
                                 query.get("uwp_sort_by", [""])[0])
            if VARIANT == "slow":
                time.sleep(4.5)
            if ACTIVE and sleep:
                time.sleep(min(int(sleep.group(1)), 10))
            return self._send(200, '<body class="page uwp_users_page"><ul class="users-list"></ul></body>')
        found = re.fullmatch(re.escape(PREFIX) + r"/wp-content/plugins/([a-z0-9-]+)/readme\.txt", url.path)
        if found and found.group(1) in READMES and VARIANT not in ("activeonly", "slow"):
            title, old, new = READMES[found.group(1)]
            version = old if MODE == "vuln" else new
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        self._send(404, "not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
        if MODE == "catchall":
            return self._catchall()
        if MODE == "other":
            return self._send(200, "<body class=\"home\">welcome</body>")
        if self.path != PREFIX + "/wp-admin/admin-ajax.php" or form.get("action") != ["gmw_info_window_init"]:
            return self._send(404, "not found", "text/plain")
        if not ACTIVE:
            return self._send(200, "")
        if (form.get("form[component]") != ["posts_locator"] or form.get("form[prefix]") != ["pt"]
                or "location[location_id]" not in form):
            return self._send(500, "<p>There has been a critical error on this website.</p>")
        if form.get("location[object_id]") != [POST]:
            return self._send(500, "<p>There has been a critical error on this website.</p>")
        if form.get("form[info_window_template][content_path]") == ["../wp-links-opml.php"]:
            return self._send(200, OPML)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
