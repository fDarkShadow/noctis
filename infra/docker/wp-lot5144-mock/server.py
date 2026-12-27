#!/usr/bin/env python3
"""WordPress plugin mock of lot 5144.

W_PLUGIN   e-shops, hits-counter, tidy-up, emember or ucl
W_MODE     vuln or patched
W_PREFIX   directory WordPress lives under (default "")
W_VARIANT  "" default; "other" the readme belongs to another plugin; "echo" a catch-all echoing
           every request; (ucl) "noreadme" no readme.txt, "nopages" no listing page at all;
           (emember) "noreadme" assets only, "libs" only bundled libraries are loaded,
           "corever" the asset carries the WordPress version and there is no readme
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PLUGIN = os.environ.get("W_PLUGIN", "ucl")
VULN = os.environ.get("W_MODE", "patched") == "vuln"
PREFIX = os.environ.get("W_PREFIX", "")
VARIANT = os.environ.get("W_VARIANT", "")

SLUGS = {
    "e-shops": "e-shops-cart2",
    "hits-counter": "hits-counter",
    "tidy-up": "tidy-up",
    "emember": "wp-eMember",
    "ucl": "ultimate-classified-listings",
}


def readme():
    if VARIANT == "other":
        return "=== Another Plugin ===\nContributors: someone\nStable tag: 1.0\n"
    if PLUGIN == "e-shops":
        return "=== e-shops-cart2 ===\nContributors: Hands, Inc.\nStable tag: %s\n" % ("1.0.3" if VULN else "1.0.4")
    if PLUGIN == "tidy-up":
        head = "=== Tidy Up ===\nContributors: johnny5\nStable tag: trunk\n\n== Changelog ==\n\n"
        return head + ("= 1.2 = \n* Drafts\n\n= 1.3 = \n* WP 2.8\n" if VULN else "= 1.3 = \n* WP 2.8\n\n= 1.4 = \n* Fix\n")
    if PLUGIN == "hits-counter":
        return ("=== Plugin Name ===\nContributors: BlueSuiter\nTags: Post Hits Counter\n"
                "Stable tag: trunk\n")
    if PLUGIN == "emember":
        return "=== WP eMember ===\nStable tag: %s\n" % ("10.6.6" if VULN else "10.6.7")
    return "=== Ultimate Classified Listings ===\nContributors: webcodingplace\nStable tag: %s\n" % (
        "1.3" if VULN else "1.4")


def toolbar(query):
    value = parse_qs(query).get("layout", ["grid"])[0]
    # WordPress adds slashes to $_GET; 1.3 prints it as is, 1.4 through esc_attr().
    value = value.replace('"', '\\"')
    if not VULN:
        value = html.escape(value, quote=True)
    return ('<div class="uclwp-top-bar clearfix"><form method="GET" action="#">'
            '<input type="hidden" name="layout" value="%s"></form></div>' % value)


class Handler(BaseHTTPRequestHandler):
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
        if VARIANT == "echo":
            return self._send(200, "You asked for " + unquote(self.path))
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query)
        if path == "/wp-content/plugins/%s/readme.txt" % SLUGS[PLUGIN]:
            if VARIANT in ("noreadme", "libs", "corever"):
                return self._send(404, "Not found")
            return self._send(200, readme(), "text/plain")
        base = "http://mock" + PREFIX
        if PLUGIN == "emember" and path == "/":
            asset = base + "/wp-content/plugins/wp-eMember/"
            if VARIANT == "libs":
                return self._send(200, "<script src='%sjs/libs/jquery.tools.js?ver=1.2.7'></script>" % asset)
            version = "10.6.6" if VULN else "10.6.7"
            if VARIANT == "corever":
                version = "6.7.1"
            return self._send(200, "<link rel='stylesheet' href='%scss/eMember_style.css?ver=%s'>" % (asset, version))
        if PLUGIN == "ucl":
            if query.get("rest_route") == ["/wp/v2/pages"]:
                if VARIANT == "nopages":
                    return self._send(200, "[]", "application/json")
                link = (base + "/?page_id=5").replace("/", "\\/")
                # The shortcode prints its markup instead of returning it, so it lands before the JSON.
                return self._send(200, '<div class="uclwp-bs-wrapper"></div>[{"link":"%s"}]' % link,
                                  "application/json")
            if path == "/" and query.get("page_id") == ["5"] and VARIANT != "nopages":
                return self._send(200, "<html><body>" + toolbar(url.query) + "</body></html>")
            if path == "/":
                return self._send(200, "<html><body class='uclwp-site'>Blog</body></html>")
        if path == "/":
            return self._send(200, "<html><body>Blog</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
