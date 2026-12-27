#!/usr/bin/env python3
"""ABCApp Creator, Advanced Online Ordering, ZIJ KART, Ads Booster (file inclusion) and WP Timeline
(version pages).

LOT_PRODUCT: abc | bnd | zij | apb | wpt
LOT_MODE:    vuln | patched | other (plain site) | catchall (returns the OPML to every request)
             | subdir (WordPress under /blog)
             | zij only: buffered (output buffering: the OPML comes with HTTP 500)
             | wpt only: asset (version only in a page asset) | wpver (asset carries the WordPress
               version) | libs (only bundled libraries)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "abc")
MODE = os.environ.get("LOT_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>\n\t\tLiens pour Mock\t\t</title>\n'
        '\t</head>\n\t<body>\n</body>\n</opml>\n')

# product -> (request value, traversal prefix of a working include)
PARAM = {"abc": ("object", "../../../../"), "bnd": ("tn", "../../../../../"),
         "zij": ("zkm", "../../../../"), "apb": ("content_name", "../../../../../")}

TL = "/wp-content/plugins/wp-timelines/"
WPVER = "3.6.7"


def timeline_home():
    version = "3.6.8" if MODE == "patched" else "3.6.7"
    head = '<meta name="generator" content="WordPress %s" />' % WPVER if MODE == "wpver" else ""
    tags = '<script src="%sjs/swiper.min.js?ver=3.4.2"></script>' % TL
    if MODE != "libs":
        tags += '<script src="%sjs/template.js?ver=%s"></script>' % (TL, version)
    return "<html><head>%s%s</head><body>mock</body></html>" % (head, tags)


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

    def _timeline(self, path):
        if path == "/":
            return self._send(200, timeline_home())
        if MODE in ("vuln", "patched") and path == TL + "readme.txt":
            version = "3.6.8" if MODE == "patched" else "3.6.7"
            return self._send(200, "=== WP Timeline ===\r\nStable tag: %s\r\n" % version, "text/plain")
        return self._send(404, "Not found")

    def _handle(self, form):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, OPML, "text/xml")
        if MODE == "other":
            return self._send(200, "<html><body>plain site</body></html>")
        if PRODUCT == "wpt":
            return self._timeline(url.path)
        args = {k: v[0] for k, v in parse_qs(url.query).items()}
        args.update(form)
        endpoint = None
        if PRODUCT == "abc" and url.path == PREFIX + "/" and "app-creator-api" in args:
            endpoint = True
        if PRODUCT == "bnd" and url.path == PREFIX + "/" and args.get("rest_route") == "/bnd-rest-api/load_template":
            endpoint = True
        ajax = self.command == "POST" and url.path == PREFIX + "/wp-admin/admin-ajax.php"
        if PRODUCT == "zij" and ajax and args.get("action") == "zijkart_ajax":
            endpoint = True
        if PRODUCT == "apb" and ajax and args.get("action") == "apb_get_ajax_content":
            endpoint = True
        if not endpoint:
            return self._send(404, "Not found")
        name, up = PARAM[PRODUCT]
        included = MODE != "patched" and args.get(name) == up + "wp-links-opml"
        out = OPML if included else ""
        if PRODUCT == "abc":
            return self._send(200, out + "null", "application/json")
        if PRODUCT == "bnd":
            return self._send(200, json.dumps(out).replace("/", "\\/"), "application/json")
        if PRODUCT == "zij":
            return self._send(200 if included and MODE != "buffered" else 500, out + "<p>There has been a critical error on this website.</p>")
        return self._send(200, out if included else "Content cannot be shown.")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        self._handle({k: v[0] for k, v in parse_qs(data).items()})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
