#!/usr/bin/env python3
"""WordPress readme / home page / saveList.php emulation for the lot 4152 tests (2024 CVEs)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("LOT4152_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")

# product -> (slug, readme file, readme title, vulnerable stable tag, patched stable tag, changelog)
PRODUCTS = {
    "compute": ("compute-links", "readme.txt", "Compute Links", "1.2.1", "1.2.2", ""),
    "vmax": ("vmax-project-manager", "readme.txt", "Vmax Project Manager", "4.3", "4.4",
             "= 1.1 - October 15, 2017 =\n\n= 1.0 - September 20, 2017 =\n"),
    "ssv": ("ssv-events", "readme.txt", "SSV Events", "trunk", "3.2.8", "= 3.1.7 =\n\n= 3.2.4 =\n"),
    "ump": ("indeed-membership-pro", "readme.txt", "Ultimate Membership Pro", "12.7", "12.8", ""),
    "postmash": ("postmash", "README.txt", "postMash - custom post order", "1.2.0", "1.3.0", ""),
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

    def _route(self):
        """Path below the WordPress root, or None when nothing is installed there."""
        path = urlparse(self.path).path
        if MODE == "subdir":
            return path[len("/blog"):] if path.startswith("/blog/") else None
        return path

    def do_GET(self):
        path = self._route()
        if PRODUCT not in PRODUCTS or path is None:
            return self._send(404, "Not found")
        slug, readme, title, vuln_tag, fixed_tag, changelog = PRODUCTS[PRODUCT]
        tag = vuln_tag if VULN else fixed_tag
        if MODE == "other":
            slug_readme = f"=== Another Plugin ===\nStable tag: {vuln_tag}\n"
        else:
            slug_readme = f"=== {title} ===\nStable tag: {tag}\n\n== Changelog ==\n\n{changelog}"
        if path == f"/wp-content/plugins/{slug}/{readme}" and MODE not in ("asset", "libs"):
            return self._send(200, slug_readme)
        if path == "/":
            base = f"/wp-content/plugins/{slug}/assets"
            html = ['<link href="/wp-includes/css/dashicons.min.css?ver=7.0.1">']
            if MODE == "asset":
                ver = "12.7" if VULN else "12.8"
                html.append(f'<link href="{base}/css/style.min.css?ver={ver}">')
                html.append(f'<script src="{base}/js/swiper.min.js?ver=8.4.5"></script>')
            if MODE == "libs":
                html.append(f'<script src="{base}/js/swiper.min.js?ver=8.4.5"></script>')
                html.append(f'<script src="{base}/js/select2.min.js?ver=11.0.2"></script>')
                html.append(f'<link href="{base}/css/core.css?ver=7.0.1">')
            return self._send(200, "<html><head>" + "".join(html) + "</head></html>", "text/html")
        self._send(404, "Not found")

    def do_POST(self):
        path = self._route()
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if (PRODUCT != "postmash" or MODE in ("other", "version")
                or path != "/wp-content/plugins/postmash/saveList.php"):
            return self._send(404, "Not found")
        sent = parse_qs(raw).get("m", [""])[0]
        renamed = re.search(r'"renamed"\s*:\s*"((?:[^"\\]|\\.)*)"', sent)
        title = ""
        if renamed:
            value = renamed.group(1)
            if VULN:
                sleep = re.search(r"SLEEP\((\d+)\)", value)
                if sleep:
                    time.sleep(min(int(sleep.group(1)), 10))
            else:
                value = value.replace("'", "\\'")
            title = f", post_title='{value}'"
        self._send(200, f"Update Pages: \nUPDATE wp_posts SET menu_order='1'{title}, post_status='publish' WHERE ID='0'\n",
                   "text/html; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
