#!/usr/bin/env python3
"""WordPress mock: plugin readme files of five plugins and the Easy Filtering shortcode page."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "xtra")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# product -> (slug, readme file, title line, Stable tag when vulnerable / fixed, changelog when vulnerable, fixed version)
PLUGINS = {
    "xtra": ("xtra-settings", "readme.txt", "=== XTRA Settings ===", "2.1.8", "2.1.9",
             ["2.1.8", "2.1.7", "2.1.6"], "2.1.9"),
    "flx": ("flx-dashboard-groups", "README.txt", "\ufeff=== FLX Dashboard Groups ===", "trunk", "trunk",
            ["0.0.1", "0.0.2", "0.0.7"], "0.0.8"),
    "tax": ("tax-report-for-woocommerce", "readme.txt", "===  Tax Report for WooCommerce  ===", "2.2", "2.3",
            ["2.2 - 20-February-2023", "2.1 - 12-May-2022"], "2.3"),
    "easy": ("easy-filtering", "README.txt", "=== Easy Filtering===", "4.3", "4.3",
             ["2.5.0", "2.4.1", "2.4.0"], "2.6.0"),
    "zazzle": ("sc-simple-zazzle", "readme.txt", "=== SC Simple Zazzle ===  ", "2.0.0  ", "2.0.1  ",
               ["2.0.0  ", "1.1.6  "], "2.0.1  "),
}


def readme():
    slug, _, title, tag_v, tag_p, log, fixed = PLUGINS[PRODUCT]
    if os.environ.get("MOCK_OTHER_PRODUCT"):
        title = "=== Another Plugin ==="
    if not VULN:
        log = [fixed] + log
    lines = [title, "Contributors: someone", "Stable tag: " + (tag_v if VULN else tag_p), "",
             "== Changelog ==", ""]
    for v in log:
        lines += ["= %s =" % v, "* change", ""]
    return "\r\n".join(lines)


def filter_page(search):
    # WordPress slashes quotes in $_GET; the plugin turns spaces into "+". The fixed build escapes the value.
    value = search.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'").replace(" ", "+")
    if not VULN:
        value = value.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")
    if os.environ.get("MOCK_OTHER_PRODUCT"):
        # A theme search form that reflects the same parameter: not this plugin.
        return '<html><body><form><input id="s" name="search" value="%s"></form></body></html>' % value
    return ('<html><head><link rel="stylesheet" href="%s/wp-content/plugins/easy-filtering/public/assets/css/filters.css'
            '?ver=1.0.0"></head><body><div class="easy-filtering-container">\n'
            '<input type="hidden" name="filter_search_string" id="filter_search_string" value="%s">\n'
            '</div></body></html>' % (PREFIX, value))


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
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        if os.environ.get("MOCK_CATCH_ALL"):
            # Answers 200 to anything and echoes the request, escaped.
            echo = self.path.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            return self._send(200, "<html><body>root:x:0:0 %s</body></html>" % echo)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        slug, name = PLUGINS[PRODUCT][0], PLUGINS[PRODUCT][1]
        if path == "/wp-content/plugins/%s/%s" % (slug, name):
            return self._send(200, readme(), "text/plain")
        if PRODUCT == "easy" and not os.environ.get("MOCK_NO_PAGE"):
            route = query.get("rest_route", [""])[0]
            if path == "/wp-json/wp/v2/pages" or (path == "/" and route == "/wp/v2/pages"):
                host = self.headers.get("Host", "localhost")
                link = "http://%s%s/shop/" % (host, PREFIX)
                return self._send(200, json.dumps([{"link": link}], separators=(",", ":")).replace("/", "\\/"), "application/json")
            if path == "/shop/":
                return self._send(200, filter_page(query.get("search", [""])[0]))
        if path == "/":
            return self._send(200, "<html><body>WordPress</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
