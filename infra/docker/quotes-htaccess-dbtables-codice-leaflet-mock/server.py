#!/usr/bin/env python3
"""Mock of five WordPress plugins (CVE-2025-27267, -27269, -27271, -27275, -27278).

WP_PLUGIN  random-quotes | htaccess-login-block | db-tables-importexport | woo-codice-fiscale
           | mapfig-premium-leaflet-map-maker
WP_MODE    vuln      affected release (Random Quotes, Codice Fiscale and Leaflet Maps also reflect)
           version   affected release, no reflection (PHP without ext/mysql, WooCommerce off)
           noreadme  reflects, readme blocked
           escaped   affected version string, values escaped by hand
           patched   later release, values escaped
           oldwc     Codice Fiscale beside an old WooCommerce (wc/v1 and wc/v2 only), no readme
           nowc      reflects, but the route index lists no WooCommerce namespace and there is no readme
           catchall  unrelated server echoing every value, no readme
WP_PREFIX  optional directory the site lives under (e.g. /blog)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PLUGIN = os.environ.get("WP_PLUGIN", "random-quotes")
MODE = os.environ.get("WP_MODE", "patched")
PREFIX = os.environ.get("WP_PREFIX", "")
PATCHED = MODE == "patched"
ESCAPES = MODE in ("patched", "escaped")
REFLECTS = MODE in ("vuln", "noreadme", "escaped", "patched", "nowc", "oldwc")

# title, contributor, last affected release, hypothetical later release
README = {
    "random-quotes": ("=== Random Quotes ===", "srcoley", "1.3", "1.4"),
    "htaccess-login-block": ("=== Plugin Name ===", "anton.aleksandrov", "0.9a", "1.0"),
    "db-tables-importexport": ("=== DB Tables Import/Export ===", "Bigbabert", "1.0.1", "1.0.2"),
    "woo-codice-fiscale": ("=== WOO Codice Fiscale ===", "andrew_fisher", "1.6.3", "1.6.4"),
    "mapfig-premium-leaflet-map-maker": ("=== AcuGIS Leaflet Maps ===", "AcuGIS", "5.1.1.0", "5.1.1.1"),
}
README_FILE = "README.txt" if PLUGIN == "woo-codice-fiscale" else "readme.txt"


def readme():
    title, contributor, last, later = README[PLUGIN]
    version = later if PATCHED else last
    stable = "5.2" if PLUGIN == "htaccess-login-block" else version
    stable = "trunk" if PLUGIN == "random-quotes" else stable
    return (f"{title}\r\nContributors: {contributor}\r\nStable tag: {stable}\r\n\r\n"
            "Simple plugin to block login hijackers using apache and .htaccess.\r\n\r\n"
            f"== Changelog ==\r\n\r\n= {version} =\r\n* Fix\r\n\r\n= 0.99 =\r\n* Older\r\n"
            if PLUGIN == "htaccess-login-block" else
            f"{title}\r\nContributors: {contributor}\r\nStable tag: {stable}\r\n\r\n"
            f"== Changelog ==\r\n\r\n= {version} =\r\n* Fix\r\n\r\n= 0.1 =\r\n* First release\r\n")


def out(value):
    return html.escape(value) if ESCAPES else value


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

    def _handle(self, form):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "catchall":
            echo = " ".join(f'{k}="{v}" value="{v}"' for k, v in {**query, **form}.items())
            return self._send(200, f"<html><body><div {echo}></div></body></html>")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        plugin_dir = f"/wp-content/plugins/{PLUGIN}/"
        if path == plugin_dir + README_FILE and MODE not in ("noreadme", "nowc", "oldwc"):
            return self._send(200, readme(), "text/plain")
        if PLUGIN == "random-quotes" and REFLECTS and path == plugin_dir + "ajax.php":
            if query.get("mode") == "update" and "quote" in query and "id" in query:
                return self._send(200, "updated: " + out(query["id"]))
            return self._send(200, "")
        if PLUGIN == "woo-codice-fiscale" and REFLECTS:
            if path == "/" and query.get("rest_route") == "/":
                wc = "" if MODE == "nowc" else ',"wc\\/v1","wc\\/v2"' if MODE == "oldwc" else ',"wc\\/v3","wc\\/store"'
                return self._send(200, '{"namespaces":["oembed\\/1.0","wp\\/v2"%s]}' % wc, "application/json")
            if path == "/wp-admin/admin-ajax.php":
                if form.get("action") == "set_woocf":
                    return self._send(200, out(form.get("country", "")))
                return self._send(400, "0")
        if PLUGIN == "mapfig-premium-leaflet-map-maker" and path == "/wp-admin/admin-ajax.php" and query.get("action") == "view_map":
            # the only saved map is number 2
            if not REFLECTS or query.get("id") != "2":
                return self._send(200, "<html><body>Map not Found!")
            height, width = (out(query.get(k, "500").replace('"', '\\"')) for k in ("height", "width"))
            return self._send(200, f'<html><body><div id="map_canvas" class="col-md-12" style="height: {height}; width: {width};"></div></body></html>')
        if path != "/":
            return self._send(404, "Not found")
        return self._send(200, "<html><body>WordPress</body></html>")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode(errors="replace")
        self._handle({k: v[0] for k, v in parse_qs(body).items()})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
