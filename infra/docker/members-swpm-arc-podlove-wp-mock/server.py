#!/usr/bin/env python3
"""WordPress sites with the five plugins of lot 5325, one plugin per container.

MOCK_PRODUCT  members | swpm | arc | cbp | podlove
MOCK_CASE     (empty)  readme, assets and the behaviour of the image's mode
              version  readme of the affected release, nothing restricted or exposed
              noreadme behaviour of the image's mode, readme and assets hidden
              asset    no readme, the front page asset gives the version (swpm, arc, cbp, podlove)
              current  newest affected release (members: search only, REST closed)
              quote    another product whose search page quotes the Members error sentence
              other    another product: none of the five plugins
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "members")
CASE = os.environ.get("MOCK_CASE", "")

# Members has no fixed release for the site search yet: 3.4.0 stands for a later one.
# slug, readme file, readme title, affected release, fixed release, asset
PLUGINS = {
    "members": ("members", "readme.txt", "Members - Membership & User Role Editor Plugin", "3.2.10", "3.4.0", ""),
    "swpm": ("simple-membership", "readme.txt", "Simple Membership", "4.5.5", "4.5.6",
             "css/swpm.common.css"),
    "arc": ("anonymous-restricted-content", "README.txt", "Anonymous Restricted Content", "1.6.5", "1.6.6",
            "public/css/arc-public.css"),
    "cbp": ("control-block-patterns", "readme.txt", "Build & Control Block Patterns - Boost up Gutenberg Editor",
            "1.3.5.4", "1.3.5.5", "assets/css/control-block-patterns.css"),
    "podlove": ("podlove-podcasting-plugin-for-wordpress", "readme.txt", "Podlove Podcast Publisher", "4.0.11",
                "4.0.12", "css/admin-font.css"),
}
SLUG, README, TITLE, AFFECTED, FIXED, ASSET = PLUGINS[PRODUCT]
# "current": the newest affected release, where only part of the leak is left
CURRENT = {"members": "3.3.7", "swpm": "4.9.5"}
VERSION = CURRENT[PRODUCT] if CASE == "current" else AFFECTED if VULN or CASE == "version" else FIXED
EXPOSED = VULN and CASE not in ("version", "other", "quote")

NOTICES = {
    "members": '<div class=\\"members-access-error\\">Sorry, but you do not have permission to view this content.<\\/div>',
    "swpm": '<div class=\\"swpm-post-not-logged-in-msg\\">You need to be logged in to view this content.<\\/div>',
}


def post_list(path):
    public = '{"id":1,"title":{"rendered":"Hello world!"},"content":{"rendered":"<p>Welcome<\\/p>"}}'
    # Members 3.2.11 and later keep restricted posts out of the REST API
    if not EXPOSED or "pages" in path or (PRODUCT == "members" and CASE == "current"):
        return "[%s]" % public
    if PRODUCT == "arc":
        return '[%s,"This content was restricted from anonymous access."]' % public
    if PRODUCT in NOTICES:
        item = '{"id":4,"title":{"rendered":"Members area"},"content":{"rendered":"%s\\n"}}' % NOTICES[PRODUCT]
        return "[%s,%s]" % (public, item)
    return "[%s]" % public


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        base = "/wp-content/plugins/%s/" % SLUG
        visible = CASE not in ("other", "quote", "noreadme", "asset")
        if url.path == base + README and visible:
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSION), "text/plain")
        if url.path == "/" and "s" in query:
            notice = ""
            if PRODUCT == "members" and (EXPOSED or CASE == "quote"):
                notice = "<p>Sorry, but you do not have permission to view this content.</p>"
            return self._send(200, '<html><body class="search search-results">%s</body></html>' % notice)
        if url.path == "/" and "rest_route" not in query:
            link = ""
            if ASSET and CASE not in ("other", "noreadme"):
                link = "<link rel='stylesheet' href='/wp-content/plugins/%s/%s?ver=%s' />" % (SLUG, ASSET, VERSION)
            return self._send(200, "<html><head>%s</head><body>A WordPress site</body></html>" % link)
        route = query.get("rest_route", [""])[0] or url.path[len("/wp-json"):]
        if (url.path.startswith("/wp-json/") or "rest_route" in query) and re.match(r"^/wp/v2/(posts|pages)$", route):
            return self._send(200, post_list(route), "application/json; charset=UTF-8")
        if url.path == "/wp-admin/admin-post.php":
            return self.admin_post(query)
        return self._send(404, "Not found")

    def admin_post(self, query):
        if CASE == "other":
            return self._send(200, "")
        if PRODUCT == "cbp" and query.get("action") == ["ctrlbp-settings-export"]:
            if not EXPOSED:
                return self._send(200, "")
            name = re.sub(r"[^A-Za-z0-9_-]", "", query.get("id", [""])[0])
            return self._send(200, "false", "application/octet-stream",
                              [("Content-Disposition", "attachment; filename=%s.json" % name)])
        if PRODUCT == "podlove" and query.get("podlove_export") == ["1"] and EXPOSED:
            return self._send(200, "<export/>", "text/xml; charset=UTF-8",
                              [("Content-Disposition", "attachment; filename=mock.podlove.2026-01-01.xml.gz")])
        return self._send(200, "")

    do_HEAD = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
