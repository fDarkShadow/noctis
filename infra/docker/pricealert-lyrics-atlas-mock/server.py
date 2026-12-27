#!/usr/bin/env python3
"""WordPress mock for CVE-2024-52469 to -52473 (LOT5113_PRODUCT picks the plugin)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_LOT5113_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT5113_PRODUCT", "")
# "other": the readme belongs to another plugin; "plain": vulnerable release whose output is escaped;
# "catchall": every path answers 200 with the decoded query string
VARIANT = os.environ.get("LOT5113_VARIANT", "")
PREFIX = os.environ.get("LOT5113_PREFIX", "")

PLUGINS = {
    # product: (slug, readme title, vulnerable, fixed)
    "pricealert": ("price-alert-woocommerce", "WooCommerce Price Alert", "1.0.4", "1.0.5"),
    "dynamicurl": ("dynamic-url-seo", "Dynamic URL SEO", "1.0", "1.2"),
    "elementor": ("extensions-for-elementor", "Extensions for Elementor", "2.0.40", "2.0.41"),
    "weather": ("weather-atlas", "Weather Atlas Widget", "3.0.3", "3.0.4"),
    "karaoke": ("html5-lyrics-karaoke-player", "HTML5 Lyrics Karaoke Player", "2.4", "2.5"),
}


def readme(title, version):
    if PRODUCT == "pricealert" and version == "1.0.4":
        # the published readme names no release
        return f"=== {title} ===\nTested up to: 5.2.2\n\n== Changelog ==\n\n= 1.0 =\n"
    if PRODUCT == "dynamicurl":
        stable = "5.3" if version == "1.0" else version
        return f"\ufeff=== {title} ===\nStable tag: {stable}\nVersion: {version}\n\n== Changelog ==\n\n= 1.0 =\n"
    if PRODUCT == "weather":
        return (f"=== {title} ===\nStable tag:         trunk\n\n== Changelog ==\n\n= {version} =\n"
                "*Release Date: 2025-07-03*\n\n= 3.0.0 =\n")
    return f"=== {title} ===\nStable tag: {version}\n\nDescription.\n"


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
        query = parse_qs(url.query)
        if VARIANT == "catchall":
            echoed = " ".join(v for values in query.values() for v in values)
            return self._send(200, f"<html><body>Welcome {echoed}</body></html>")
        if PRODUCT not in PLUGINS or not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        slug, title, vuln, fixed = PLUGINS[PRODUCT]
        version = vuln if VULN else fixed
        path = url.path[len(PREFIX):]
        escaped = VARIANT == "plain" or not VULN
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            if VARIANT == "other":
                title, version = "Some Other Plugin", "1.0"
            return self._send(200, readme(title, version), "text/plain")
        if VARIANT == "other":
            return self._send(404, "Not found")
        if PRODUCT == "karaoke" and path == f"/wp-content/plugins/{slug}/html5lyrics/share.php":
            title_value = query.get("mp3", [""])[0].rsplit("/", 1)[-1]
            if escaped:
                title_value = html.escape(title_value, quote=True)
            return self._send(200, '<html><head><title>Share This</title></head><body><h2>SHARE THIS PLUGIN</h2>'
                                   f'<a href="https://twitter.com/intent/tweet?status={title_value}++x">t</a></body></html>')
        if PRODUCT == "elementor":
            if query.get("rest_route") == ["/wp/v2/pages"]:
                link = f"http://{self.headers.get('Host')}{PREFIX}/homes/".replace("/", "\\/")
                content = '<div class=\\"ee_mb_property_listing \\" id=\\"ee_mb_property_listing\\">'
                return self._send(200, f'[{{"link":"{link}","content":{{"rendered":"{content}"}}}}]', "application/json")
            if path == "/homes/":
                # WordPress slashes request values before the plugin prints them
                view = query.get("view", [""])[0].replace("\\", "\\\\").replace('"', '\\"')
                if escaped:
                    view = html.escape(view, quote=True)
                return self._send(200, f'<html><body><div class="ee_mb_property_listing {view}" '
                                       'id="ee_mb_property_listing"></div></body></html>')
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
