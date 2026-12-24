#!/usr/bin/env python3
"""WordPress sites with one of: BugsPatrol, White Rabbit or Lagom theme (style.css), Subscribe to Download or
Captivate Sync plugin.

WPL_PRODUCT: bugspatrol | whiterabbit | lagom | subscribe-to-download | captivatesync-trade
WPL_MODE:    vuln (last affected version) | patched (first version outside the range)
WPL_VARIANT: "" | other (another product at the same path)
             | asset (no readme, version on an asset ?ver=) | libonly (only library assets) | lite (the Lite plugin)
             | noloadmore (no "Load More" button) | echo (replies "no_more" to everything) | old (2.x release)
             | noreadme (readme.txt blocked)
WPL_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

PRODUCT = os.environ.get("WPL_PRODUCT", "lagom")
VULN = os.environ.get("WPL_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPL_VARIANT", "")
PREFIX = os.environ.get("WPL_PREFIX", "")
NONCE = "065cc56d9f"

THEMES = {
    "bugspatrol": ("BugsPatrol", "1.5.0", "1.5.1"),
    "whiterabbit": ("White Rabbit", "1.5.2", "1.5.3"),
    "lagom": ("Lagom", "2.0", "2.0.1"),
}
PAGES = {}

if PRODUCT in THEMES:
    name, last, nxt = THEMES[PRODUCT]
    if VARIANT == "other":
        name = "Twenty Twenty-Four"
    PAGES["/wp-content/themes/%s/style.css" % PRODUCT] = (
        "text/css", "/*\n  Theme Name: %s\n  Version: %s\n*/\n" % (name, last if VULN else nxt))
elif PRODUCT == "subscribe-to-download":
    version = "2.0.9" if VULN else "2.1.0"
    base = "/wp-content/plugins/subscribe-to-download"
    title = {"other": "Another Plugin", "lite": "Subscribe to Download Lite"}.get(VARIANT, "Subscribe to Download")
    if VARIANT not in ("asset", "libonly"):
        PAGES[base + "/readme.txt"] = ("text/plain", "=== %s ===\nStable tag: %s\n" % (title, version))
    asset = {"libonly": "js/select2.min.js", "asset": "js/std-frontend.js"}.get(VARIANT)
    link = '<script src="%s%s/%s?ver=%s"></script>' % (PREFIX, base, asset, version) if asset else ""
    PAGES["/"] = ("text/html", '<html><head><meta name="generator" content="WordPress 6.8.1">%s</head><body>Blog</body></html>' % link)
else:
    version = "2.0.26" if VARIANT == "old" else ("3.0.3" if VULN else "3.2.2")
    title = "Another Plugin" if VARIANT == "other" else "Captivate Sync"
    if VARIANT != "noreadme":
        PAGES["/wp-content/plugins/captivatesync-trade/readme.txt"] = (
            "text/plain", "=== %s ===\nStable tag: %s\n" % (title, version))
    asset = "" if VARIANT == "other" else (
        '<link rel="stylesheet" href="/wp-content/plugins/captivatesync-trade/captivate-sync-assets/css/dist/shortcode-min.css">')
    PAGES["/"] = ("text/html", '<html><head>%s</head><body><a href="/podcast/">Podcast</a></body></html>' % asset)
    button = ""
    if VARIANT != "noloadmore":
        button = ('<script>\nvar cfmsync_front = {"ajaxurl":"/wp-admin/admin-ajax.php","ajaxnonce":"%s"};\n'
                  '</script><button>Load More</button>' % NONCE)
    PAGES["/podcast/"] = ("text/html", "<html><body>%s</body></html>" % button)


def loadmore(form):
    """Reply of admin-ajax.php?action=shortcode-loadmore."""
    if VARIANT == "echo":
        return 200, "no_more"
    if form.get("_nonce", [""])[0] != NONCE:
        return 200, "<p><strong>ERROR:</strong> Something went wrong!</p>"
    if not VULN:
        # 3.2.2 reads shortcode_atts as an array: a string makes PHP fail.
        return 500, "<p>There has been a critical error on this website.</p>"
    data = base64.b64decode(form.get("shortcode_atts", [""])[0]).decode("latin-1")
    m = re.match(r'O:11:"ArrayObject":3:\{.*s:7:"show_id";s:(\d+):"([^"]*)";', data)
    if not m or int(m.group(1)) != len(m.group(2)):
        return 500, "<p>There has been a critical error on this website.</p>"
    return 200, "no_more" if m.group(2) else "nothing_found"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, ct, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _path(self):
        path = self.path.split("?")[0]
        if not path.startswith(PREFIX + "/"):
            return None
        return path[len(PREFIX):]

    def do_GET(self):
        page = PAGES.get(self._path())
        if page:
            self._send(200, *page)
        else:
            self._send(404, "text/plain", "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        form = parse_qs(body)
        if (PRODUCT == "captivatesync-trade" and self._path() == "/wp-admin/admin-ajax.php"
                and form.get("action", [""])[0] == "shortcode-loadmore"):
            code, reply = loadmore(form)
            self._send(code, "text/html", reply)
        else:
            self._send(400, "text/plain", "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
