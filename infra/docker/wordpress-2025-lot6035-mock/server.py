#!/usr/bin/env python3
"""WordPress plugins of CVE-2025-22593/22594/22595/22628/22631. LOT6035_PRODUCT picks the plugin,
LOT6035_MODE=vuln serves the affected release (anything else: the fixed or escaping one).
LOT6035_VARIANT: nopage = the plugin is there but no page holds its form; other = another plugin's
readme and a search page that escapes the request."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6035_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT6035_PRODUCT", "")
VARIANT = os.environ.get("LOT6035_VARIANT", "")

# slug, readme title, contributors, affected release, fixed release
PLUGINS = {
    "laika": ("laika-pedigree-tree", "Laika Pedigree Tree", "burria", "1.4", "1.5"),
    "bus": ("better-user-shortcodes", "Better User Shortcodes", "hccoder", "1.0", "1.1"),
    "mailing": ("wp-mailing-group", "Mailing Group Listserv", "marcusbs", "2.0.9", "3.0.0"),
    "filled": ("filled-in", "Filled In", "johnny5, FolioVision", "1.9.2", "1.9.3"),
    "marketing": ("marketing-automation", "Marketing Automation", "vbout", "1.2.6.8", "1.2.6.9"),
}
# products whose test sends a probe to a form page: page name, and the form's marker
FORMS = {"bus": ("login", "bus-loginform"), "mailing": ("subscribe", "mailingrequestform")}


def readme():
    slug, title, who, old, new = PLUGINS[PRODUCT]
    version = old if VULN else new
    stable = "trunk " if PRODUCT == "filled" else version
    return ("=== %s ===\r\nContributors: %s\r\nStable tag: %s\r\n\r\n== Changelog ==\r\n\r\n"
            "= %s =\r\n* Fixes\r\n\r\n= 0.9 =\r\n* First release\r\n" % (title, who, stable, version))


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

    def _page(self, query, post):
        if PRODUCT == "bus":
            value = query.get("username", [""])[0]
            if not VULN:
                value = html.escape(value)
            errors = '<p class="bus-loginform-error">%s</p>' % value if "username" in query else ""
            return '<html><body><div id="bus-loginform">%s<form method="post"></form></div></body></html>' % errors
        value = post.get("fname", [""])[0]
        if not VULN:
            value = html.escape(value)
        return ('<html><body><form class="validate" action="" method="post" id="mailingrequestform">'
                '<input type="text" size="40" id="fname" name="fname" value="%s"/></form></body></html>' % value)

    def _handle(self, post):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        if url.path == "/wp-content/plugins/%s/readme.txt" % PLUGINS[PRODUCT][0]:
            if VARIANT == "other":
                return self._send(200, "=== Another Plugin ===\r\nContributors: someone\r\nStable tag: 0.5\r\n"
                                  "\r\n== Changelog ==\r\n\r\n= 0.5 =\r\n", "text/plain")
            return self._send(200, readme(), "text/plain")
        form = FORMS.get(PRODUCT) if not VARIANT else None
        if url.path == "/wp-json/wp/v2/pages":
            content = '<div id="%s"></div>' % form[1] if form else "<p>Sample</p>"
            pages = [{"link": "http://wp.example/?page_id=5", "content": {"rendered": content}}]
            return self._send(200, json.dumps(pages, separators=(",", ":")).replace("/", "\\/"), "application/json")
        if url.path == "/" and form and query.get("page_id") == ["5"]:
            return self._send(200, self._page(query, post))
        if url.path == "/":
            echo = " ".join(v[0] for v in list(query.values()) + list(post.values()))
            return self._send(200, "<html><body><p>Results for %s</p></body></html>" % html.escape(echo))
        return self._send(404, "Not found")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._handle(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
