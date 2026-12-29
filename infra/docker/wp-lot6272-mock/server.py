#!/usr/bin/env python3
"""WordPress mock for the CVE-2025-8281/11560/12629/12684/69392 feeds.

WP_PRODUCT: the plugin slug
WP_MODE:    vuln | patched
WP_VARIANT: other (product absent) | noform (WP Talroo: no jobs page)
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "")
VULN = os.environ.get("WP_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WP_VARIANT", "")

# slug: (readme title, readme file, vulnerable version, fixed version)
PLUGINS = {
    "imoney": ("iMoney", "readme.txt", "0.36", "0.37"),
    "wps-team": ("Team Members Showcase", "README.txt", "3.4.7", "3.5.0"),
    "broken-link-manager": ("Broken Link Manager", "readme.txt", "0.6.5", "0.6.6"),
    "url-shortify": ("URL Shortify - Simple, Powerful and Easy URL Shortener", "readme.txt", "1.11.2", "1.11.3"),
    "wp-jobs2careers": ("WP Talroo", "readme.txt", "2.4", "2.5"),
}


def readmes():
    if VARIANT == "other" or PRODUCT not in PLUGINS:
        return {}
    name, filename, vuln, fixed = PLUGINS[PRODUCT]
    v = vuln if VULN else fixed
    # WP Talroo ships "Stable tag: trunk": only the changelog carries the version
    tag = "trunk" if PRODUCT == "wp-jobs2careers" else v
    body = "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Changes.\n" % (name, tag, v)
    return {"/wp-content/plugins/%s/%s" % (PRODUCT, filename): body}


def jobs_form(value):
    value = value if VULN else html.escape(value, quote=True).replace("&#x27;", "&#039;")
    return ("<div id='j2c-search-form'><form method='get' action=/?page_id=4  name='j2c_search_form' "
            "id='j2c-search-form-display' ><input type='hidden' name='page_id' value=4 />"
            "<input type='text' name='search' placeholder='Keywords' value='%s' id='j2c-keywords' /></form></div>" % value)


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

    def do_GET(self):
        u = urlsplit(self.path)
        query = parse_qs(u.query)
        form = PRODUCT == "wp-jobs2careers" and VARIANT not in ("other", "noform")
        if u.path == "/" and query.get("rest_route") == ["/wp/v2/pages"]:
            pages = []
            if form:
                pages = [{"link": "http://wp.example/?page_id=4", "content": {"rendered": jobs_form("")}}]
            # as the plugin does when the job service is unreachable: an error line before the JSON
            noise = "<b>Exception:</b>  Unable to connect to Talroo.\n\n" if form else ""
            self._send(200, noise + json.dumps(pages).replace("/", "\\/"), "application/json")
        elif form and u.path == "/" and query.get("page_id") == ["4"]:
            self._send(200, jobs_form(query.get("search", [""])[0]))
        elif u.path in readmes():
            self._send(200, readmes()[u.path], "text/plain")
        elif u.path == "/":
            self._send(200, "<html><body>Home</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
