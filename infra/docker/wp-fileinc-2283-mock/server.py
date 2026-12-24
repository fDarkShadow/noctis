#!/usr/bin/env python3
"""WordPress mock for one plugin (LOT2283_APP): WP Travel Engine (wte) or WP Food (food).
LOT2283_MODE: vuln, patched, nolisting (vulnerable readme, no page with the token), crawled (food:
the menu page is only linked from the front page), other (no WordPress), catchall (every request
answers with the OPML export; fixed readme)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("LOT2283_APP", "wte")
MODE = os.environ.get("LOT2283_MODE", "patched")
DIR = os.environ.get("LOT2283_DIR", "")
NONCE = "0a1b2c3d4e"
# slug, readme file, readme title, last affected, fixed
PLUGINS = {
    "wte": ("wp-travel-engine", "README.txt",
            "WP Travel Engine - Tour Booking Plugin - Tour Operator Software", "6.3.5", "6.3.6"),
    "food": ("wp-food", "readme.txt", "WP Food ordering and Restaurant Menu", "1.1", "2.8"),
}
SLUG, NAME, TITLE, LAST, FIXED = PLUGINS[APP]
VULN = MODE in ("vuln", "nolisting", "crawled")
VERSION = LAST if VULN else FIXED
README = "=== " + TITLE + " ===\nContributors: noctis\nRequires at least: 5.0\nStable tag: " + VERSION + "\n"
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links</title></head>\n<body>\n</body>\n</opml>\n'
MENU = '<form><input type="hidden"  name="food_nounce" value="' + NONCE + '"></form>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        url = urlsplit(self.path)
        if MODE == "other" or not url.path.startswith(DIR + "/"):
            return None, None
        return url.path[len(DIR):], parse_qs(url.query)

    def do_GET(self):
        path, query = self._route()
        if path == "/wp-content/plugins/" + SLUG + "/" + NAME:
            self._send(200, README, "text/plain; charset=utf-8")
        elif APP == "wte" and path == "/" and MODE != "nolisting" and query.get("post_type") == ["trip"]:
            self._send(200, '<div class="wte-category-outer-wrap" data-filter-nonce="' + NONCE + '"></div>')
        elif APP == "food" and MODE == "crawled" and path == "/carte-du-jour/":
            self._send(200, MENU)
        elif APP == "food" and MODE not in ("nolisting", "crawled") and path == "/menu/":
            self._send(200, MENU)
        elif path == "/":
            self._send(200, '<html><body>A WordPress site <a href="' + DIR + '/carte-du-jour/">Menu</a></body></html>')
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        path, query = self._route()
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not Found")
        elif APP == "wte" and query.get("action") == ["wte_show_ajax_result"]:
            self._trips(form)
        elif APP == "food" and form.get("action") == ["exfood_loadmore"]:
            self._dishes(form)
        else:
            self._send(400, "0")

    def _json(self, data):
        # PHP's json_encode escapes slashes
        return json.dumps(data, separators=(",", ":")).replace("/", "\\/")

    def _trips(self, form):
        if form.get("nonce") != [NONCE]:
            self._send(403, '{"success":false}', "application/json")
            return
        mode = form.get("mode", ["grid"])[0]
        html = '<div class="category-main-wrap">Trip 1</div>'
        if MODE == "catchall" or (VULN and mode.endswith("/../wp-links-opml")):
            html = '<div class="category-main-wrap">' + OPML + "</div>"
        elif mode not in ("grid", "list"):
            self._send(200, "", "application/json")
            return
        self._send(200, self._json({"success": True, "data": {"data": html}}), "application/json")

    def _dishes(self, form):
        if form.get("food_nounce") != [NONCE]:
            self._send(200, "Security check")
            return
        style = json.loads(form.get("param_shortcode", ["{}"])[0]).get("style", "1")
        html = '<div class="item-grid">Pizza</div>'
        if MODE == "catchall" or (VULN and style.endswith("/../wp-links-opml")):
            html = '<div class="item-grid">' + OPML + "</div>"
        # wp-food undoes the slash escaping before sending
        self._send(200, json.dumps({"html_content": html, "html_modal": ""}), "text/html; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
