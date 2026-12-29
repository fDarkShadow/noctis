#!/usr/bin/env python3
"""WordPress mock for the CVE-2025-67918/67923/67927/67930/67932 feeds.

WP_PRODUCT: woffice | jetengine | linkwhisper | ehive | listeo
WP_MODE:    vuln | patched
WP_VARIANT: other (product absent) | noform (eHive: no page with the form) | libsonly (Listeo: library links only)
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

README = "=== {name} ===\nStable tag: {v}\n\n== Changelog ==\n\n= {v} =\n* Changes.\n"


def version(vuln, fixed):
    return vuln if VULN else fixed


def asset(path, v):
    return '<script src="/wp-content/plugins/%s?ver=%s"></script>' % (path, v)


def home():
    tags = ""
    if VARIANT == "other":
        tags = asset("other-plugin/assets/js/frontend.js", "1.0.0")
    elif PRODUCT == "jetengine":
        tags = asset("jet-engine/assets/js/frontend/frontend.js", version("3.7.7", "3.7.8"))
    elif PRODUCT == "listeo":
        tags = asset("listeo-core/assets/js/select2.min.js", "1.0.0")
        if VARIANT != "libsonly":
            # an own file with its own number and one carrying the WordPress version come first
            tags += asset("listeo-core/assets/js/drilldown.js", "1.0.0")
            tags += asset("listeo-core/assets/css/listeo-core.css", "6.8.1")
            tags += asset("listeo-core/assets/js/frontend.js", version("2.0.18", "2.0.19"))
    return "<html><head>%s</head><body>Home</body></html>" % tags


def ehive_form(value):
    value = value if VULN else html.escape(value, quote=True).replace("&#x27;", "&#039;")
    return ('<div class="ehive-search"><form class="ehive-search" name="ehive-search-form" action="#" method="get">'
            "<input class='ehive-query' type='text' name='eHive_query' value='%s'/></form></div>" % value)


def files():
    if VARIANT == "other":
        return {}
    if PRODUCT == "woffice":
        return {"/wp-content/themes/woffice/style.css":
                "/*\nTheme Name: Woffice\nVersion: %s\n*/\n" % version("5.4.30", "5.4.31")}
    if PRODUCT == "linkwhisper":
        return {"/wp-content/plugins/link-whisper/readme.txt":
                "Link Whisper Free\nStable Tag: %s\n\n== Changelog ==\n\n= %s =\n* Changes.\n" % ((version("0.8.8", "0.8.9"),) * 2)}
    if PRODUCT == "ehive":
        return {"/wp-content/plugins/ehive-search/readme.txt":
                README.format(name="eHive Search", v=version("2.5.0", "2.5.1"))}
    return {}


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
        form = PRODUCT == "ehive" and VARIANT not in ("other", "noform")
        if u.path == "/" and query.get("rest_route") == ["/wp/v2/pages"]:
            pages = []
            if form:
                pages = [{"link": "http://wp.example/collection-search/", "content": {"rendered": ehive_form("")}}]
            self._send(200, json.dumps(pages).replace("/", "\\/"), "application/json")
        elif form and u.path == "/collection-search/":
            self._send(200, ehive_form(query.get("eHive_query", [""])[0]))
        elif u.path in files():
            self._send(200, files()[u.path], "text/plain")
        elif u.path == "/":
            self._send(200, home())
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
