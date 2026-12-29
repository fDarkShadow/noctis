#!/usr/bin/env python3
"""WordPress mock for Pinpoll, e-shops, Scroll rss excerpt and ShoutOut (readme) and WP App Bar (admin-ajax)
(MOCK_PRODUCT). MOCK_VARIANT=other serves another product; =echo (WP App Bar) sends the posted values back
as they are, without the plugin's markup. MOCK_PREFIX moves WordPress into a sub-directory."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "pinpoll")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# slug, readme title, last affected version, later version, "Stable tag" of the readme (None: the version)
PLUGINS = {
    "pinpoll": ("pinpoll", "Pinpoll", "4.0.0", "4.0.1", "trunk"),
    "eshops": ("e-shops-cart2", "e-shops-cart2", "1.0.4", "1.0.5", None),
    "scroll": ("scroll-rss-excerpt", "Scroll rss excerpt", "5.0", "5.1", None),
    "shoutout": ("shoutout", "ShoutOut", "4.0.2", "4.0.3", None),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, title, old, new, tag = PLUGINS[PRODUCT]
        if urlsplit(self.path).path != "%s/wp-content/plugins/%s/readme.txt" % (PREFIX, slug):
            return self._send(404, "Not found")
        version = old if VULN else new
        if VARIANT == "other":
            title = "Another Plugin"
        history = "".join("= %s =\r\n* Release.\r\n\r\n" % v for v in ("1.0", version))
        return self._send(200, "=== %s ===\r\nStable tag: %s\r\n\r\n== Changelog ==\r\n\r\n%s"
                          % (title, tag or version, history))

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if PRODUCT != "appbar" or urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        form = {k: v[0] for k, v in parse_qs(body).items()}
        number = form.get("app_bar_feature_number", "")
        if VARIANT == "echo":
            return self._send(200, "action=%s number=%s" % (form.get("action"), number), "text/html")
        if VARIANT == "other" or form.get("action") != "app_bar_settings" or form.get("app_bar_feature") != "phone":
            return self._send(400, "0", "text/html")
        # WordPress slashes $_POST before the plugin reads it
        number = number.replace("\\", "\\\\").replace('"', '\\"')
        if not VULN:
            number = html.escape(number)
        return self._send(200, '<input type="text" name="app-bar-features[%s][phone]" '
                               'placeholder="Enter your phone number" />' % number, "text/html; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
