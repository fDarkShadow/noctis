#!/usr/bin/env python3
"""Mock of five WordPress plugins (CVE-2025-23683, -23685, -23686, -23687, -23688).

WP_PLUGIN  macme | romancart | amo | woo | cobwebo
WP_MODE    vuln     affected release, request value written back unescaped
           version  affected release, page not reflecting (blocked or plugin inactive)
           bare     woo only: README.txt present, no asset version on the home page
           patched  later release: value escaped, later version, or a guarded plugin file
           catchall unrelated server: echoes every value, answers 500 to any .php file
WP_PREFIX  optional directory the site lives under (e.g. /blog)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PLUGIN = os.environ.get("WP_PLUGIN", "macme")
MODE = os.environ.get("WP_MODE", "patched")
PREFIX = os.environ.get("WP_PREFIX", "")
PATCHED = MODE == "patched"
BASE = "/wp-content/plugins"


def readme():
    if PLUGIN == "macme":
        return f"{BASE}/macme/readme.txt", f"=== MACME ===\nStable tag: {'1.3' if PATCHED else '1.2'}\n"
    if PLUGIN == "romancart":
        later = "= 0.0.3 =\n* Escape output\n\n" if PATCHED else ""
        return (f"{BASE}/romancart-on-wordpress/readme.txt",
                "=== Plugin Name ===\nTags: RomanCart,Roman,Cart\nStable tag: trunk\n\nRomanCart on Wordpress is easy to use.\n"
                f"\n== Changelog ==\n\n{later}= 0.0.2 =\n* Tools page\n\n= 0.0.1 =\n* First\n")
    if PLUGIN == "amo":
        return (f"{BASE}/admin-menu-organizer/readme.txt",
                f"=== Admin Menu Organizer ===\nContributors: phpdevca\nStable tag: {'1.0.2' if PATCHED else '1.0.1'}\n")
    if PLUGIN == "woo":
        return (f"{BASE}/woo-store-mode/README.txt",
                "=== Plugin Name ===\nContributors: simonhunter-1\nStable tag: 4.9\n\n"
                "Adds restaurant-style opening and closing hours functionality to Woocommerce stores.\n")
    return None, None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "catchall":
            echo = "<html><body>" + " ".join(f"{k}={v}" for k, v in query.items()) + "</body></html>"
            return self._send(500 if url.path.endswith(".php") else 200, "" if url.path.endswith(".php") else echo)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        show = {"vuln": str, "patched": html.escape}.get(MODE)
        readme_path, text = readme()
        if readme_path and path == readme_path:
            return self._send(200, text, "text/plain")
        if PLUGIN == "macme" and show and path == f"{BASE}/macme/googleviz/viualize-google-search.php":
            return self._send(500, "<html><head><title>MACME - searching google for: "
                              f"\"{show(query.get('s', ''))}\"</title></head><body>")
        if PLUGIN == "woo" and path == "/":
            if query.get("pagename") == "shop" and show:
                return self._send(200, f"<p>Currently displaying products from {show(query.get('mode', ''))}.</p>")
            asset = {"version": "1.0.1", "vuln": "1.0.1", "patched": "1.0.2"}.get(MODE)
            link = (f"<link href='{BASE}/woo-store-mode/public/css/rone-woo-store-mode-public.css?ver={asset}'>"
                    if asset else "")
            return self._send(200, f"<html><head>{link}</head><body>WordPress</body></html>")
        if PLUGIN == "cobwebo" and path == f"{BASE}/cobwebo-url/cobwebo-url.php":
            # A guarded file returns early with an empty page; the real 1.0 file stops on a fatal error.
            return self._send(200 if PATCHED else 500, "")
        return self._send(200 if path == "/" else 404, "<html><body>WordPress</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
