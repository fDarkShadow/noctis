#!/usr/bin/env python3
# Mock of four WordPress plugins (lot 6178): their readme files and the standalone heatmap script of UXsniff.
# MOCK_PRODUCT selects one plugin, MOCK_VARIANT a special case.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

# slug: (readme of the affected release, readme of the fixed or a later hypothetical release)
PRODUCTS = {
    "ux-sniff": (
        "=== UXsniff AI-powered Heatmaps and Session Recordings === \nContributors: uxsniff\nStable tag: 1.3.3\n",
        "=== UXsniff AI-powered Heatmaps and Session Recordings === \nContributors: uxsniff\nStable tag: 1.3.4\n",
    ),
    "workbox-video-from-vimeo-youtube-plugin": (
        "=== Workbox Video from Vimeo & Youtube Plugin ===\r\nStable tag: trunk\r\n\r\n== Changelog ==\r\n\r\n= 2.0 =\r\n* Galleries\r\n\r\n= 3.2.2 =\r\n* CSS\r\n",
        "=== Workbox Video from Vimeo & Youtube Plugin ===\r\nStable tag: trunk\r\n\r\n== Changelog ==\r\n\r\n= 3.2.2 =\r\n* CSS\r\n\r\n= 3.2.3 =\r\n* Escaping\r\n",
    ),
    "dn-shipping-by-weight": (
        "=== Shipping by Weight for WooCommerce ===\nContributors: digireturn\nStable tag: 1.1.1\n",
        "=== Shipping by Weight for WooCommerce ===\nContributors: digireturn\nStable tag: 1.2.2\n",
    ),
    "html5-video-player-with-playlist": (
        "=== HTML5 Video Player with Playlist ===\nStable tag: 2.50\n",
        "=== HTML5 Video Player with Playlist ===\nStable tag: 2.51\n",
    ),
}
MODE = os.environ.get("MOCK_MODE", os.environ.get("MOCK_DEFAULT", "patched"))
SLUG = os.environ.get("MOCK_PRODUCT", "ux-sniff")
VARIANT = os.environ.get("MOCK_VARIANT", "")
AFFECTED, LATER = PRODUCTS[SLUG]
BASE = os.environ.get("MOCK_PREFIX", "") + f"/wp-content/plugins/{SLUG}"
ESCAPES = MODE != "vuln" or VARIANT == "handpatched"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._send(200, f"<html><body>Welcome {unquote(self.path)}</body></html>", "text/html")
        if SLUG == "ux-sniff" and url.path == f"{BASE}/fsheatmap.php" and VARIANT not in ("blocked", "other"):
            width = parse_qs(url.query).get("w", ["1200"])[0]
            if ESCAPES:
                width = html.escape(width)
            return self._send(200, "<script>url: 'https://api.uxsniff.com/json/wp_raw-heatmap.php?url='</script>\n"
                                   f'<iframe id="renderer" src="" class="frame" width="{width}" height="1"></iframe>\n',
                              "text/html; charset=UTF-8")
        if url.path != f"{BASE}/readme.txt":
            return self._send(404, "Not found")
        if VARIANT == "other":
            return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n")
        self._send(200, AFFECTED if MODE == "vuln" else LATER)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
