#!/usr/bin/env python3
"""BulletProof Security, Custom Related Posts, Tabby Checkout, Allmart Core and Ultimate Video Player.

LOT_PRODUCT: bps | crp | tabby | allmart | uvp
LOT_MODE:    vuln | patched | version (affected release, flaw not reachable) | other (no such plugin)
             | asset (version only in a home page asset) | stale (old readme, fixed assets)
             | catchall (tabby: every wc-ajax action is rejected)
             | wpver (no readme, the plugin asset carries the WordPress version, no generator)
"""
import io
import os
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "bps")
MODE = os.environ.get("LOT_MODE", "patched")

# slug, readme title, affected release, fixed release
PLUGINS = {
    "bps": ("bulletproof-security", "BulletProof Security", "6.9", "7.0"),
    "crp": ("custom-related-posts", "Custom Related Posts", "1.8.0", "1.8.1"),
    "tabby": ("tabby-checkout", "Tabby Checkout", "5.8.4", "5.9.1"),
    "allmart": ("allmart-core", "Allmart Core", "1.0.0", "1.0.1"),
    "uvp": ("fwduvp", "Ultimate Video Player", "10.1", "11.0"),
}
ASSETS = {"allmart": "assets/js/allmart-core.js", "uvp": "js/FWDUVPlayer.js"}
SLUG, TITLE, OLD, NEW = PLUGINS[PRODUCT]
VERSION = NEW if MODE in ("patched", "catchall") else OLD
BASE = "/wp-content/plugins/" + SLUG + "/"

ZIPS = {
    "admin/login/lsm-master.zip": "lsm-master.csv",
    "admin/wizard/bps-settings-export.zip": "setup-wizard-export.php",
    "admin/core/cc-master.zip": "cc-master.txt",
}


def make_zip(name):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, "noctis mock export\n")
    return buf.getvalue()


def entry(pid, status):
    return ('{"id":%d,"title":"Item \\"%d\\"","permalink":"http:\\/\\/mock\\/?p=%d","status":"%s",'
            '"date":"2026-01-01 00:00:00","excerpt":""}' % (pid, pid, pid, status))


def home():
    if MODE == "other":
        return '<html><script src="/wp-content/plugins/other/a.js?ver=1.0"></script></html>'
    tags = ""
    if PRODUCT in ASSETS:
        ver = NEW if MODE == "stale" else "6.9.1" if MODE == "wpver" else VERSION
        tags = '<script src="%s%s?ver=%s"></script>' % (BASE, ASSETS[PRODUCT], ver)
        tags += '<script src="%slib/swiper.min.js?ver=0.1"></script>' % BASE
    return "<html><head>%s</head><body>mock</body></html>" % tags


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _rest(self, route):
        if PRODUCT != "crp" or MODE == "other":
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        if route == "/wp/v2/posts":
            return self._send(200, '[{"id":11},{"id":13}]', "application/json")
        if route == "/wp/v2/pages":
            return self._send(200, "[]", "application/json")
        if route == "/custom-related-posts/v1/relations/11":
            entries = ['"13":' + entry(13, "publish")]
            if MODE == "vuln":
                entries.append('"12":' + entry(12, "draft"))
            elif MODE == "patched":
                # stale status of a post published after it was linked
                entries.append('"13":' + entry(13, "draft"))
            return self._send(200, '{"from":{%s},"to":[]}' % ",".join(entries), "application/json")
        if route.startswith("/custom-related-posts/v1/relations/"):
            return self._send(200, '{"from":[],"to":[]}', "application/json")
        if route in ("/wp/v2/posts/11", "/wp/v2/posts/13"):
            return self._send(200, '{"id":%s}' % route.rsplit("/", 1)[1], "application/json")
        if route == "/wp/v2/posts/12":
            return self._send(401, '{"code":"rest_forbidden","data":{"status":401}}', "application/json")
        return self._send(404, '{"code":"rest_post_invalid_id"}', "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if "rest_route" in query:
            return self._rest(query["rest_route"][0])
        if "wc-ajax" in query:
            registered = MODE == "vuln" and query["wc-ajax"][0] == "get_order_history"
            if PRODUCT == "tabby" and (registered or MODE in ("catchall", "other")):
                return self._send(403, "-1")
            return self._send(200, "")
        if url.path == "/":
            return self._send(200, home())
        if MODE == "other" or not url.path.startswith(BASE):
            return self._send(404, "Not found")
        name = url.path[len(BASE):]
        if name == "readme.txt" and MODE not in ("asset", "wpver"):
            return self._send(200, "=== %s ===\r\nStable tag: %s\r\n" % (TITLE, VERSION), "text/plain")
        if PRODUCT == "bps" and MODE == "vuln" and name in ZIPS:
            return self._send(200, make_zip(ZIPS[name]), "application/zip")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
