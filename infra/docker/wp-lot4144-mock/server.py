#!/usr/bin/env python3
"""Version files and unauthenticated handlers of the lot 4144 WordPress plugins and themes.

MODE: vuln or patched. PRODUCT: the plugin or theme slug, or "other" (another product's version file under every
slug). BEHAVIOR: always500 (every handler request fails), inactive (version file present, code does not run),
breaks (every handler request fails once the date object was received, as on an overloaded server),
display_errors (the fatal error is printed in a 200 reply), silent (the fatal error gives an empty 200 reply).
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT4144_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
BEHAVIOR = os.environ.get("BEHAVIOR", "")

# slug -> (kind, title, vulnerable version, fixed version)
PRODUCTS = {
    "ajax-random-posts": ("plugin", "AJAX Random Posts", "0.3.3", "0.4"),
    "referrer-detector": ("plugin", "Referrer Detector", "4.2.1.0", "4.3"),
    "personalization-by-flowcraft": ("plugin", "Advanced Personalization", "1.2.2", "1.3.0"),
    "xin": ("theme", "Xin", "1.0.8.1", "1.1.0"),
    "airin-blog": ("theme", "Airin Blog", "1.6.1", "1.9.8"),
}
# a serialized DateTime without its date: PHP raises a fatal error when it rebuilds it
BAD = 'O:8:"DateTime":0:{}'
HOME = "<html><head><title>Blog</title></head><body><ul><li>Hello</li></ul></body></html>"
CRITICAL = "<p>There has been a critical error on this website.</p>"
FATAL = "<br />\n<b>Fatal error</b>:  Invalid serialization data for DateTime object in <b>x.php</b>"
# the harmless payload of each feed; anything else fails, so that a broken control does not pass the tests
CONTROLS = {
    'a:1:{s:7:"post_id";i:1;}',
    "a:0:{}",
    'a:1:{s:21:"geoplugin_countryName";s:1:"x";}',
    'a:1:{s:9:"post_type";s:13:"noctis-absent";}',
    'O:8:"DateTime":3:{s:4:"date";s:26:"2000-01-01 00:00:00.000000";s:13:"timezone_type";i:3;'
    's:8:"timezone";s:3:"UTC";}',
}
broken = []


def version_file(kind, title, version):
    if kind == "plugin":
        return "=== %s ===\nContributors: x\nStable tag: %s\n" % (title, version)
    return "/*\nTheme Name: %s\nAuthor: x\nVersion: %s\n*/\n" % (title, version)


def decoded(value):
    try:
        return base64.b64decode(value).decode()
    except ValueError:
        return ""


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

    def _answer(self, payload, safe_body):
        """A handler that unserializes `payload`; the fixed release never fails on it."""
        if BEHAVIOR == "breaks" and (payload == BAD or broken):
            broken.append(True)
            return self._send(500, CRITICAL)
        if payload == BAD:
            if not VULN:
                return self._send(200, safe_body)
            if BEHAVIOR == "display_errors":
                return self._send(200, FATAL)
            if BEHAVIOR == "silent":
                return self._send(200, "")
        elif payload in CONTROLS:
            return self._send(200, safe_body)
        return self._send(500, CRITICAL)

    def _active(self, slug):
        return PRODUCT == slug and BEHAVIOR != "inactive"

    def do_GET(self):
        path = urlsplit(self.path).path
        for slug, (kind, title, old, new) in PRODUCTS.items():
            name = "readme.txt" if kind == "plugin" else "style.css"
            if path != "/wp-content/%ss/%s/%s" % (kind, slug, name):
                continue
            if PRODUCT == "other":
                return self._send(200, version_file(kind, "Another " + kind, "1.0.0"), "text/plain")
            if PRODUCT == slug:
                return self._send(200, version_file(kind, title, old if VULN else new), "text/plain")
        if path == "/":
            cookie = self.headers.get("Cookie", "")
            if BEHAVIOR == "always500" and cookie:
                return self._send(500, CRITICAL)
            if self._active("personalization-by-flowcraft") and cookie.startswith("prsnl-plg_user-location="):
                return self._answer(decoded(unquote(cookie.split("=", 1)[1])), HOME)
            return self._send(200, HOME)
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        path = urlsplit(self.path).path
        if BEHAVIOR == "always500":
            return self._send(500, CRITICAL)
        if path == "/":
            if self._active("ajax-random-posts") and form.get("ajaxrp_action") == "get_posts":
                return self._answer(decoded(form.get("data", "")), "<ul></ul>")
            if self._active("referrer-detector") and form.get("rdetector_action") == "get_box":
                return self._answer(decoded(form.get("data", "")), "")
            return self._send(200, HOME)
        if path == "/wp-admin/admin-ajax.php":
            if self._active("xin") and form.get("action") == "xin_portfolio":
                return self._answer(form.get("ptdata", ""), "")
            if self._active("airin-blog") and form.get("action") == "airinblog-action-loadmore":
                return self._answer(form.get("query", ""), "")
            return self._send(400, "0")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
